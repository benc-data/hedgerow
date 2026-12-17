# Contributing

Thanks for trying Hedgerow. During the beta, the most useful contributions are:

- **Bug reports**, especially driver or ORM incompatibilities. Please use the bug report
  template: it asks for the proxy version (image tag or commit), the driver and its
  version, and the database version. Include the statement (with values replaced) and the
  proxy log at `-log-level debug`. The proxy logs message types and field names, never values.
- **Statements that are refused but should work.** Tell us the query pattern and why you
  need it.
- **Pull requests** with tests.

## Ground rules

These are in [CLAUDE.md](CLAUDE.md), and every change must keep them:

1. Never log, print, return in an error, or alert on a protected value or key material.
2. No home-made cryptography: use the Go standard library and `golang.org/x/crypto`.
3. Fail closed: refuse with a proper database error rather than forward something
   unprotected.
4. Every change comes with tests. Protocol and rewrite changes also need an integration
   test against a real database.
5. No secrets in the repository.

## Running the checks

```sh
make test lint
make integration     # Docker, or HEDGEROW_TEST_PG_DSN / HEDGEROW_TEST_MONGO_URI
make leaktest
make demo
```
