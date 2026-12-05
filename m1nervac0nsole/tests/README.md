# m1nervac0nsole Tests

Black-box Go test suites (`package foo_test`) and local test fixtures for `m1nervac0nsole`. For the repository-wide suite index and host runner (`tests/run.sh`), see [`../../tests/README.md`](../../tests/README.md).

## Running tests

From `m1nervac0nsole/`:

```sh
go test -p 1 ./... -count=1 -timeout 2400s     # serial: DB suites share one PostgreSQL database
go test github.com/structuredstanza/norma/...  # nested SDK module
cd web && npm run test -- --run                # Vitest UI tests (48 test files)
node --test extension/queue.test.mjs           # MV3 extension queue unit tests
```

DB integration tests in `agent`, `config`, `db`, `enrich`, `evidence`, `guard`, `intercept`, `llmrec`, and `server` silently `--- SKIP` unless `M1NERVAC0NSOLE_PG_DSN` points at a live PostgreSQL 16 database. `internal/testlock` holds PostgreSQL advisory lock `7337741002` on a pinned connection for the lifetime of each DB-backed test binary so suites do not race each other.

## Relocated black-box Go suites (`tests/go/`)

| Package | Files | Tests | What it covers |
|---|---|---|---|
| `tests/go/config` | 1 | 3 | `config.json` loading and `M1NERVAC0NSOLE_*` env overrides |
| `tests/go/manifest` | 4 | 19 | TOML manifest validation, streaming `RunReader`/`ParseReader`, golden fixtures (`testdata/golden/`), live builtin coverage |
| `tests/go/nativeproxy` | 1 | 11 | Host native provider-proxy HTTP client |
| `tests/go/scope` | 1 | 3 | Engagement scope exclusion precedence and enforcement |
| `tests/go/useragent` | 1 | 1 | Source walk ensuring outbound requests set `useragent` headers |

## Fixtures (`tests/fixtures/`)

- [`fixtures/browser_gate.py`](fixtures/browser_gate.py) — local HTTP login/CSRF fixture used to verify headless Chromium (`browser/`) gate execution on a non-loopback guest address.

### Deliberately not moved

`useragent/test_useragent_test.go` resets the package's private `value`, `loaded`, and `mu` state
between cases. `Set("")` cannot substitute because it is a no-op, and the symbols are
unexported, so an external test package cannot reach them. Keeping it beside the code is
the honest option; rewriting it would mean subprocess isolation for the same assertion.

`third_party/norma/agentcore` keeps its white-box test files beside the package because tests read the private
`Session.compactor` and `Session.registry` fields and share package-local helpers. `export_test.go`
does not help: Go compiles a package's `_test.go` files only for tests in that package's
own directory, so an external test package never sees the accessors — verified with a
throwaway module. The only route would be exporting internal fields in production code
purely for tests, which is not a trade worth making.

`server` (180 files, 641 tests), `db` (92 files, 352 tests), `agent` (70 files, 230 tests), `traffic` (27 files, 106 tests), `notify` (11 files, 75 tests), `browser` (10 files, 60 tests), `execbox` (8 files, 78 tests), `intercept` (17 files, 47 tests), `evidence` (6 files, 14 tests), `llmrec` (7 files, 23 tests), `enrich` (5 files, 23 tests), `guard` (6 files, 13 tests), `mcphttp` (6 files, 9 tests), `llmpool` (4 files, 27 tests), `gateway` (4 files, 40 tests), `netpolicy` (3 files, 17 tests), `sidequestion` (3 files, 14 tests), `limits` (3 files, 16 tests), `manifest` (2 files, 6 tests), `report` (4 files, 10 tests), `cmd/m1nervac0nsole` (2 files, 3 tests), `internal/testlock` (1 file, 6 tests), `nativeproxy` (1 file, 1 test), `plan` (1 file, 8 tests), `useragent` (1 file, 4 tests), `knowledge` (1 file, 11 tests), `third_party/norma` (43 files, 164 tests), and `third_party/go-mitmproxy` (11 files, 26 tests) stay beside their code for the same reason at larger scale:
`server` alone touches hundreds of unexported identifiers.
