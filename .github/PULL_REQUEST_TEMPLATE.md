## What

<!-- One or two sentences. -->

## Why

<!-- Bug, refused query that should work, docs, or supply-chain change. -->

## Tests

- [ ] `make test lint`
- [ ] Protocol or rewrite change: integration test against a real database (`make integration`)

## Checklist

- [ ] No protected values, keys, or blind-index keys in logs, errors, alerts, or this PR
- [ ] Fail closed: a query the proxy cannot handle on a protected field is refused with a database error, not forwarded unprotected
- [ ] Docs / `docs/limitations.md` updated if behaviour or a gap changed
