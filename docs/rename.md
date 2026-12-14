# Rename record

The product was built under the working names **CloakQL** (in SPEC.md) and **fieldveil**
(the first repository), and is now **Hedgerow** (hedgerowdb.com). This page records how the
name is confined, every place it still appears, and what must never change.

## Where the name is allowed

| Place | Value |
| --- | --- |
| Go module path | `github.com/benc-data/hedgerow` (`go.mod` and every import) |
| Binary names | `hedgerow-proxy` (`cmd/hedgerow-proxy`) and `hedgerow` (`cmd/hedgerow`) |
| Brand constant | `internal/brand`: `Name = "hedgerow"`. Derived from it: `Proxy`, `CLI`, `Prefix` (`"hedgerow: "` on every error the proxy produces), `Env(...)` (`HEDGEROW_*`), `PolicyFile` (`hedgerow.yaml`) and `DraftPolicyFile` (`hedgerow.draft.yaml`) |
| Docs | README, `docs/`, SECURITY, CONTRIBUTING, CLAUDE.md, comments |

Apart from import paths and comments, no Go source outside `internal/brand` contains the
name. You can check with:

```sh
grep -rni hedgerow --include='*.go' . | grep -v 'github.com/benc-data/hedgerow' | grep -v '^./internal/brand/' | grep -v '://*'
```

## Never renamed: stored and wire formats

None of these contain the product name, so a rename never touches data:

| Identifier | Where it lives |
| --- | --- |
| `enc:v1:` ciphertext prefix | every encrypted value |
| HKDF info strings `enc:v1:…`, `canary:v1:…`, `bidx:v1:…` | key derivation (changing them changes every key) |
| `<column>__bidx` blind-index columns and fields | database schema and documents |
| `field_protection_meta` | PostgreSQL bookkeeping table and MongoDB collection |
| `fv_<table>_<column>_bidx`, `fv_<path>_bidx` | blind-index index names (`fv` is an opaque prefix left from the first working name; it is stored, so it stays) |
| `__fp_reject` statement name, `$fpreject$` dollar-quote tag | PostgreSQL wire protocol during rejections |

## Every remaining occurrence (2026-12-13)

| Area | Occurrences | Notes |
| --- | --- | --- |
| `go.mod`, Go imports | module path in every package | changes with `go mod edit -module` plus a search-and-replace on import paths |
| `internal/brand/brand.go` | `Name` | the one constant |
| `cmd/hedgerow-proxy`, `cmd/hedgerow` | directory names, doc comments | binary names |
| Environment variables | `HEDGEROW_POLICY`, `HEDGEROW_PG_DSN`, `HEDGEROW_MONGO_URI`, `HEDGEROW_PG_CATALOG_DSN` (named in policies by `catalog_dsn_env`), demo/test-only `HEDGEROW_POLICY_FILE`, `HEDGEROW_DEMO_PG_PORT`, `HEDGEROW_DEMO_MONGO_PORT`, `HEDGEROW_TEST_*` | built with `brand.Env` in Go; spelled out in compose, scripts, `.env.example` and docs |
| Policy files | `hedgerow.yaml` (default for `-policy`/`--policy`), `hedgerow.draft.yaml` (default `scan --out`), `deploy/hedgerow.yaml`, `deploy/hedgerow.bench.yaml` | |
| `Dockerfile` | user `hedgerow`, `/etc/hedgerow`, `/var/lib/hedgerow`, entrypoint `hedgerow-proxy` | |
| `deploy/docker-compose.yml` | project `hedgerow-demo`, images `hedgerow:dev` and `hedgerow-demo-app:dev`, anchor `x-hedgerow`, mount paths, `HEDGEROW_*` | |
| `.github/workflows/release.yml` | image `ghcr.io/<owner>/<repo>`, taken from the repository name | |
| `Makefile` | binary build targets | |
| `demo/` | `demo.sh` messages and paths, `bench.sh`, app title and docstring, seed street names ("Hedgerow Lane") | |
| `test/` | `hedgerow-driver-tests` (Node package name), harness policy file name, test messages, `HEDGEROW_TEST_*` | |
| Docs | README, `docs/*.md`, SECURITY.md, CONTRIBUTING.md, CLAUDE.md | |
| SPEC.md | historical build plan, written as CloakQL and since renamed by search-and-replace | |
| `docs/status.md` | records the CloakQL → Hedgerow deviation | history; keep |

No occurrences of "CloakQL" or "fieldveil" remain, except the history notes in
`docs/status.md` and this file.

## Renaming again

1. Change `internal/brand.Name`.
2. `go mod edit -module <new path>`, then replace the old import path everywhere.
3. `git mv cmd/hedgerow-proxy cmd/<new>-proxy`, `git mv cmd/hedgerow cmd/<new>`.
4. Search-and-replace `hedgerow`/`Hedgerow`/`HEDGEROW_` in the files listed above, and
   rename `deploy/hedgerow*.yaml`.
5. Users must rename their `HEDGEROW_*` environment variables, and either rename their
   policy file or pass `-policy`. No stored data changes.
6. Run `make test lint integration demo`.
