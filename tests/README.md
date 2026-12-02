# Tests

[`tests/run.sh`](run.sh) is the single entry point for the repository's core test suites. Run all areas or pass one area name:

```sh
tests/run.sh            # all (go, proxy, python, web)
tests/run.sh go         # m1nervac0nsole Go vet + tests (-p 1)
tests/run.sh proxy      # host provider-proxy tests (deployment/cliproxy/run-tests.sh)
tests/run.sh python     # deployment/lab/verification suites (stdlib unittest, 238 tests)
tests/run.sh web        # Next.js UI (Vitest, 34 test files)
```

Additional standalone checks outside `tests/run.sh`:

```sh
node --test deployment/test_extension_capture.mjs       # browser extension capture (3 tests, runs in CI)
python3 -I m1nervac0nsole/scripts/check-cjk.py          # English-only source/HTML gate
python3 -I m1nervac0nsole/scripts/check-doc-links.py    # internal Markdown link & anchor gate
python3 deployment/verify_completeness.py               # tier 1: isolated recorder byte-completeness + keylog
python3 deployment/verify_capture.py                    # tier 2: live guest capture + export check
python3 deployment/verify_learning.py ...               # tier 3: headless pre-promotion eval gate
```

## Database prerequisite for Go suites

The Go integration tests in `agent`, `config`, `db`, `enrich`, `evidence`, `guard`, `intercept`, `llmrec`, and `server` require PostgreSQL 16 via `M1NERVAC0NSOLE_PG_DSN`:

```sh
export M1NERVAC0NSOLE_PG_DSN='postgres://m1nervac0nsole:m1nervac0nsole@localhost:5432/m1nervac0nsole?sslmode=disable'
```

When `M1NERVAC0NSOLE_PG_DSN` is unset, `tests/run.sh` prints a warning because most DB tests skip while `db/` and `server/` expect a live Postgres instance and fail without one. `tests/run.sh go` passes `-p 1` because DB suites share one database.

## Why most Go tests are not in this directory

Go requires white-box test files (`package db`, `package server`, ...) to reside in the same directory as the package they test so they can call unexported helpers directly. First-party Go test files use the `test_*_test.go` naming prefix so they group together in directory listings; black-box tests (`package foo_test`) that exercise only exported APIs live in [`m1nervac0nsole/tests/go/`](../m1nervac0nsole/tests/README.md).

## Index

### `m1nervac0nsole/tests/go/` -- black-box Go tests

| Package | Files | Tests | What it covers |
|---|---|---|---|
| `m1nervac0nsole/tests/go/manifest` | 4 | 19 | Tool manifest parsing, emission, golden fixtures, live builtin manifests |
| `m1nervac0nsole/tests/go/scope` | 1 | 3 | Engagement scope: exclusion rules, enforcement |
| `m1nervac0nsole/tests/go/nativeproxy` | 1 | 11 | Native provider-proxy client |
| `m1nervac0nsole/tests/go/config` | 1 | 1 | Config loading and env overrides |
| `m1nervac0nsole/tests/go/useragent` | 1 | 1 | Outbound request identity header source walk |

Fixtures for the manifest goldens live in `m1nervac0nsole/tests/go/manifest/testdata/golden` and sample fixtures live in `m1nervac0nsole/tests/fixtures/`.

### Go tests kept beside their package (`m1nervac0nsole/`)

| Area | Files | Tests |
|---|---|---|
| `server/` | 159 | 571 |
| `db/` | 78 | 310 |
| `agent/` | 55 | 178 |
| `third_party/norma/` | 41 | 161 |
| `traffic/` | 22 | 94 |
| `execbox/` | 8 | 78 |
| `notify/` | 11 | 75 |
| `browser/` | 10 | 60 |
| `gateway/` | 3 | 32 |
| `llmpool/` | 3 | 25 |
| `third_party/go-mitmproxy/` | 11 | 26 |
| `intercept/` | 8 | 25 |
| `enrich/` | 5 | 23 |
| `llmrec/` | 6 | 21 |
| `netpolicy/` | 3 | 17 |
| `evidence/` | 6 | 14 |
| `limits/` | 2 | 14 |
| `sidequestion/` | 3 | 14 |
| `guard/` | 5 | 11 |
| `plan/` | 1 | 8 |
| `internal/` | 1 | 6 |
| `manifest/` | 2 | 6 |
| `mcphttp/` | 5 | 6 |
| `report/` | 2 | 6 |
| `useragent/` | 1 | 4 |
| `cmd/m1nervac0nsole/` | 2 | 3 |
| `nativeproxy/` | 1 | 1 |

### `tests/python/` -- stdlib `unittest` suites (238 tests total)

Run with `tests/run.sh python` or `python3 -m unittest discover -s tests/python -p 'test_*.py'`. All six suites synthesize fixtures in temporary directories and touch no live deployment state.

| File | Tests | What it covers |
|---|---|---|
| [`test_export_traces.py`](python/test_export_traces.py) | 97 | Trace export: legacy/SDK/native v2 parsing, spill recovery, tool schema & history checks, reasoning provenance & sidecar, hardened redaction, split OpenAI deltas, atomic `.tmp` staging, DPO/ORPO contrastive pairs (`--pairs`), replay caps & `replay_manifest.json` |
| [`test_lab.py`](python/test_lab.py) | 57 | Host control plane: tar archive safety, native proxy unit rendering/migration, shared-state VM guard, split `guest_dist_stale` / `dist_assets_stale` freshness, `image-build`, `resize-state`, stream rotation, `export` flags (`--pairs`, `--verify-learning`, auto `spill_dir`), `prune`, failed-export cleanup, `host-events`, `execute()` hardening |
| [`test_guest_start.py`](python/test_guest_start.py) | 43 | Guest supervisor: atomic `SKILL_MANIFEST` sync (`sync_skills`), cleanup on diagnostics failure, OpenVPN supervision, `app_env` allowlist (`M1NERVAC0NSOLE_LLM_SPILL_DIR`), capture ring sizing & reserve floor, `execbox` serve/probe gate, `sample_resources` |
| [`test_verify_completeness.py`](python/test_verify_completeness.py) | 21 | Tier-1 completeness verifier: exit codes, keylog check mapping, byte completeness across `plain`/`sse`/`big`/`ws` and `collected`/`retained`/`exported`/`consumed`, WebSocket frame/close transcript checks, ungranted-port refusal, credential isolation |
| [`test_verify_capture.py`](python/test_verify_capture.py) | 15 | Tier-2 live-guest capture verifier: prerequisite checks (`tshark`, login, settings, marker), default loopback `403` policy refusal vs `--task-id` `200`/`blocked`, `refusal not recorded` failure, export integrity assertions |
| [`test_verify_learning.py`](python/test_verify_learning.py) | 5 | Tier-3 learning eval gate: prerequisite exit `2`, full verified gate (`train.jsonl`, `pairs.jsonl`, `replay_manifest.json`, knowledge, metrics), secret leak/invalid tool JSON/provenance checks, target identifier & prompt-injection checks, replay dominance & metric regression checks |

### `deployment/cliproxy/` -- host provider proxy tests (93 tests across 19 files)

The provider proxy patches a pinned upstream CLIProxyAPI tag (`v8.0.47`), so [`deployment/cliproxy/run-tests.sh`](../deployment/cliproxy/run-tests.sh) clones the tag into `.upstream-work/`, applies [`core.patch`](../deployment/cliproxy/core.patch), and runs `go test ./...` for `cmd/provider-proxy` and `internal/{catalog,infer,lifecycle,privacy,runtime,server,store,usage}`. Requires `.upstream-work/` to exist and network access to clone upstream.

### `deployment/test_extension_capture.mjs` -- browser extension capture (3 tests)

Runs via `node --test deployment/test_extension_capture.mjs` (executed by CI's `deployment-scripts` job) using `node:vm` against `m1nervac0nsole/extension/background.js`.

### `m1nervac0nsole/web/` -- Next.js UI (34 test files)

Vitest + jsdom + Testing Library under `m1nervac0nsole/web/tests/`. Run via `tests/run.sh web` (or `cd m1nervac0nsole/web && npm run test -- --run`).

### Deployment verification scripts

See [`deployment/README.md`](../deployment/README.md#verification-tools-fixtures-and-harnesses) for `verify_completeness.py`, `verify_capture.py`, and `verify_learning.py`.
