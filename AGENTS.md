# Repository Guidelines

## Project Overview

AgentLab is a private two-layer monorepo at `/mnt/Research/AgentLab`:

- **Root layer** -- the lab/capture environment: `lab` (stdlib Python CLI driving a microsandbox VM), `deployment/` (guest image, host provider proxy, export + verification scripts), and local-only runtime state (`state/`, `exports/`, `proxy-state/`, `secrets/`).
- **`m1nervac0nsole/`** -- the application under development: m1nervac0nsole, the m1nervac0nsole-based autonomous LLM multi-agent penetration-testing console. Go backend (`module github.com/structuredstanza/AgentLab/m1nervac0nsole`, `go 1.26.10`) + Next.js 16 frontend statically exported and embedded into the single binary. PostgreSQL is the system of record. The rebrand is presentation-only: m1nervac0nsole environment, authentication, database, binary and forensic identifiers remain compatibility contracts.

AGPL-3.0 fork of upstream m1nervac0nsole; do not replace the customized deployment with a stock upstream release. The tool is offensive-security software: verification work targets local fixtures or explicitly authorized scope only (`m1nervac0nsole/CONTRIBUTING.en.md`).

## Architecture & Data Flow

```
Next.js SPA (embedded) -> /api/* -> server.Handler() mux -> Manager/Task/Engine
  -> agent (Planner/Worker/MainAgent) -> db stores (PostgreSQL) -> JSON/SSE
```

- **Entry point**: `m1nervac0nsole/cmd/m1nervac0nsole/main.go` (`run()`). Wiring order: `server.NewManager` -> `server.New` -> `srv.Handler()`.
- **Recorded HTTP boundary** (see `m1nervac0nsole/docs/design/network-layer.md`): recorded tool traffic goes through the recording proxy (`traffic/`, `-proxy`, default `127.0.0.1:8788`) and then the `gateway/` transport. The gateway authorizes from a backend-issued `netpolicy` session before dialling, resolves and pins the address, runs a uTLS Chrome handshake with strict verification, applies the operator exit, and tags its own failures with `X-M1nervac0nsole-Gateway`. The proxy URL carries the run's credential (`netpolicy.ProxyURL`); a request without one is refused, never dialled direct. An optional `noise_profile` governor (`gateway/pace.go`, `server/noise.go`) paces proxied requests per origin host with a token bucket, in-flight cap, jitter and `Retry-After` backoff; it is off by default and is not a security boundary. `Manager.RevokeSession` calls `gateway.DropSession(s.ID)` to tear down pooled origin connections for that session without disturbing other live sessions. Tool processes run unprivileged in their own network namespace via `execbox/` (with a 32 MiB `MaxRunOnceMemoryBytes` output cap and execution telemetry); relay-only sessions admit only the gateway and the resolver. Asset enrichment (`enrich/`) uses per-probe recorder sessions and fails closed if the recorder is unavailable.
- **Per task**: `Engine.Run` (`server/engine.go:1031`) starts 1 planner loop + N worker loops (`workers` setting, default 3) + deadline coordinator. Planner is the sole intent producer; workers claim one intent, execute real tools, and write facts/assets/findings back. Workers sleep on `Task.workWake` (`workWakeCh()` / `wakeWorkers()`, with `waitWakeOrTimer` fallback) instead of blind polling, and `stopTaskRuntime` tears down terminal task loops/sessions immediately while retaining retired runtimes for `StopTask`'s join barrier. When only a human can unblock the engagement the planner calls `report_blocked`, which parks the task in `needs_operator` with a `blocked_reason` until the operator resumes it.
- **Dual graph**: global asset graph (`db/assets.go`, shared, program-computed hierarchy) and per-task exploration graph (`db/exploration.go`, goals/intents/facts/findings), joined by `exploration_anchors`.
- **Memory & learning**: `db/knowledge.go` (full-text knowledge base, scopes `global|environment|company|task`), `db/reflection.go` + `db/reflect_engine.go` (per-task reflection pool, engine-derived at intent and task end, including `intent:<id>:recovery-pivot` reflections when a failed/repeated attempt pivots to a working approach that yields facts/findings, while excluding platform guard/intercept denials from error-rate noise), `db/scrub.go` (credential and target-identifier scrubbing on every write). Agents use `recall` / `knowledge_add` / `reflect` (`agent/tools_memory.go`); `server/memory.go` builds the start-of-task block (adopted `environment` entries always included) and the per-round provider (`M1NERVAC0NSOLE_MEMORY=off|inject`). Agent writes are task-private candidates, generalized on write; only an owner promotes. See `RSI.md`.
- **Agent SDK & tool surface**: vendored `m1nervac0nsole/third_party/norma/` via `replace` in `go.mod` -- `agentcore` (Session/Options), `harness` (turn loop), `llm` (Provider `Stream`/`Complete`), `tool` (CoreTool). `norma/agentcore` separates `HiddenTools` (e.g., drift-tolerant CamelCase aliases marked via `IsHiddenAlias()` in `agent/toolcatalog.go` / `agent/assembly.go`, callable directly without polluting model schemas or `SearchExtraTools`) from `DeferredTools` (skill-gated MCP tools). `norma/harness/query.go` enforces strict `json.Valid` checks on tool arguments (returning a structured tool error instead of dispatching `{}`) and a sliding-window loop breaker (nudging once before aborting with `ReasonMaxTurns`). Manifest discovery uses filtered `list_tools` (`query`, `category`, `accepts`, `ready_only`, `tool`) plus catalog-seeded `describe_tool` (`agent/toolcatalog.go`, `server/manifest_tools.go`, `server/assembly.go`).
- **Decorator chains, not DI**: provider = `agent.Config` -> optional `nativeproxy` -> `llmrec` recorder -> `llmpool.Pool` failover. Tools = base set -> `ToolAugment` (skills/MCP) -> `ToolResolve` (DB overrides) -> alias/panic wrapper -> harness hooks (`guard` audit, `intercept` allow/deny/ask with operator rule packs and an optional closed-question judge, `scope` boundary).
- **Capture & recording**: `traffic/` is a go-mitmproxy addon writing a file tree plus a **SQLite index only** (`traffic/traffic.go:305`); graphs/tasks/findings/LLM records live in PostgreSQL. `evidence/` pins finding evidence blobs independently of disposable traffic. `llmrec` automatically chains per-session wake-phase lineage tuples (`intent_id`, `turn_index`, `parent_record_id`, `verifier_outcome` in `db/schema.sql` / `llmrec/llmrec.go`) and spills response attempts above 256 KiB (`maxCaptureBytes`) into content-addressed `<sha256>.raw` files under `M1NERVAC0NSOLE_LLM_SPILL_DIR` (`/state/llm-spills` in the guest, `llmrec/capture.go`). Live traffic and LLM pool counters are exposed on authenticated `GET /api/system/runtime-stats`. On the host, `deployment/cliproxy` uses an async buffered `captureStore` for `native-sse.ndjson` with `requestKey`-scoped cleanup.
- **Secrets at rest**: credential columns (LLM keys and proxies, task credentials, MCP env, notification config, secret settings, custom tool commands) are AES-256-GCM `enc:v1:` ciphertext (`db/secrets.go`). The key is `<data dir>/secret.key` (guest `/state/m1nervac0nsole/secret.key`) or `M1NERVAC0NSOLE_SECRET_KEY_FILE`; `InitSecrets` creates it when absent, backfills legacy plaintext once under the schema lock, and refuses startup when a key cannot open existing ciphertext. Guest exports skip `KEY_MATERIAL` (`application/secret.key`, `application/traffic/_ca/mitmproxy-ca.pem`), so they carry `enc:v1:` ciphertext without the key that opens it.
- **Taxonomy knowledge**: `knowledge/` embeds MITRE ATT&CK, OWASP WSTG and CWE entries with per-source licenses and SHA-256 manifests; `knowledge.Load` verifies the digests at startup, `agent/knowledge_tool.go` serves the read-only `knowledge_lookup` tool to planner and workers, and `scripts/knowledge/build.py --check` verifies the committed pack offline.
- **State ownership**: PG authoritative; in-memory mirrors in `Manager`/`Engine`/`Server` guarded by mutexes and read through lifecycle snapshots. Runtime toggles are rows in the `settings` table, read per run.

## Key Directories

| Path | Purpose |
|---|---|
| `m1nervac0nsole/cmd/m1nervac0nsole/` | Binary entry + `execbox serve\|probe` subcommands |
| `m1nervac0nsole/server/` | HTTP API, `Manager`, `Engine`, LLM wiring, auth, scheduler, manifest tools |
| `m1nervac0nsole/agent/` | LLM roles, prompts, tool catalog/aliases, assembly, memory tools, cancel causes |
| `m1nervac0nsole/config/` | Config loader (`config.json`, `M1NERVAC0NSOLE_CONFIG`, `M1NERVAC0NSOLE_PG_DSN`, `M1NERVAC0NSOLE_SKILL_DIR`) |
| `m1nervac0nsole/db/` | PostgreSQL stores, reflection engine, scrubber, embedded `schema.sql` (idempotent, advisory-locked migration) |
| `m1nervac0nsole/traffic/`, `intercept/`, `guard/`, `scope/` | Recording MITM proxy; tool-call safety pipeline |
| `m1nervac0nsole/netpolicy/`, `gateway/`, `execbox/` | Session identity and destination authorization; origin transport; unprivileged namespace supervisor |
| `m1nervac0nsole/enrich/`, `evidence/`, `limits/`, `useragent/` | Asset auto-completion; pinned evidence store; concurrent tool-run limits; shared outbound identity |
| `m1nervac0nsole/llmpool/`, `llmrec/`, `nativeproxy/`, `mcphttp/` | LLM transport decorators, wake/spill recorder, host proxy client, MCP clients |
| `m1nervac0nsole/manifest/` | Declarative TOML tool manifests: `builtin/*.toml` (embedded) overlaid by `tool_manifests` table |
| `m1nervac0nsole/knowledge/`, `m1nervac0nsole/scripts/knowledge/` | Embedded MITRE ATT&CK/WSTG/CWE pack (+ licenses, SHA-256 manifests) and its offline generator/`--check` |
| `m1nervac0nsole/browser/`, `extension/` | CDP pipe headless Chromium driver (one browser per task); MV3 traffic-capture browser extension |
| `m1nervac0nsole/plan/`, `report/`, `notify/`, `sidequestion/` | Draft plan validator; deliverable Markdown report renderer; stateless IM/email/webhook notifiers; tool-free side-question service |
| `m1nervac0nsole/internal/testlock/` | Shared PostgreSQL advisory lock serializing DB-backed Go test packages |
| `m1nervac0nsole/tests/` | Black-box Go suites (`tests/go/{config,manifest,nativeproxy,scope,useragent}/`) + fixtures |
| `m1nervac0nsole/third_party/norma/` | Vendored agent SDK (separate module `github.com/structuredstanza/norma`, from BaaRai/Norma v0.4.6 plus local changes) |
| `m1nervac0nsole/third_party/go-mitmproxy/` | Pinned go-mitmproxy v1.9.2 copy plus the `OriginTransport` hook; `PATCH` names the base tag and every hunk |
| `m1nervac0nsole/web/` | Next.js App Router frontend (`src/app`, `src/lib`, `src/components`, `tests/`) |
| `m1nervac0nsole/skills/`, `docs/`, `scripts/`, `screenshots/` | Agent skills, design docs, ASCII/link/check scripts, UI screenshots |
| `deployment/` | Guest `Dockerfile`, `sandbox.yaml`, `image-capabilities.txt`, `guest-start.py`, `guest-export.py`, `export_traces.py`, `verify_capture.py`, `verify_completeness.py`, `verify_learning.py`, `build-cliproxy.sh`, `cliproxy/`, `m1nervac0nsole-cliproxy.service`, `agentlab-export.service`, `agentlab-export.timer`, `fixtures/`, `test_extension_capture.mjs`, `guest-dist/` |
| `tests/` | Umbrella runner (`tests/run.sh`) + Python suites (`tests/python/`) |
| `.github/` | GitHub Actions workflows (ci, web, docs, external-links, release) and issue/PR templates; jobs run from `m1nervac0nsole/` |
| `graphify-out/` | Canonical generated knowledge graph of the repo at root (gitignored; query it, don't rebuild unnecessarily; built via `graphify-out/build_root_graph.py`) |

## Development Commands

All Go/web commands run **inside `m1nervac0nsole/`** -- there is no module, Makefile, or `package.json` at the root.

```sh
# Go
cd m1nervac0nsole && go build ./... && go vet ./...
go test ./agent/ -count=1
go test -p 1 ./... -count=1 -timeout 2400s        # serial: DB suites share one database

# Web
cd m1nervac0nsole/web && npm ci
npm run build:static     # NEXT_EXPORT=1 next build -- the TypeScript/merge gate
npm run test -- --run    # vitest (188 tests across 48 files)
npm run check            # biome check (CI gate; use check:fix to autofix)

# Umbrella suites (from repo root)
tests/run.sh [all|go|proxy|python|web]

# Full binary (embeds UI; requires the static export first)
cd m1nervac0nsole && M1NERVAC0NSOLE_COMPRESS=off ./build.sh --target linux/amd64
./dev.sh                 # backend :8787 + recording proxy :8788 + next dev :5173

# Lab VM & export/eval scripts (host control plane)
./lab build | image-build [--load] | start [--vpn PROFILE] | restart [--force] | status | export [--pairs --if-due N --max-per-task N --max-per-prompt N --anchor-ratio R --verify-learning] | export-timer install|remove|status | prune <id> | stop
./lab exec -- bash -lc '...'
python3 deployment/export_traces.py --raw-dir <raw> --output-dir <out> [--pairs --max-per-task N --max-per-prompt N --anchor-ratio R --spill-dir DIR]
python3 deployment/verify_learning.py --training-dir <out> [--require-pairs --require-replay --knowledge-file FILE --candidate-metrics FILE]
```

- DB integration tests in `agent config db evidence guard intercept llmrec server` **silently `--- SKIP`** without `M1NERVAC0NSOLE_PG_DSN` (e.g. `postgres://m1nervac0nsole:m1nervac0nsole@localhost:5432/m1nervac0nsole?sslmode=disable`). A green local run can still fail CI's `go-db` job.
- `-tags embedui` is mandatory for any deployable binary; without it `server/webui_stub.go` serves 404 for the UI. `server/webui/dist/` is generated and gitignored.
- Provider proxy: `deployment/build-cliproxy.sh` (pinned CLIProxyAPI v8.0.47 + `core.patch`); tests via `deployment/cliproxy/run-tests.sh`.

## Code Conventions & Common Patterns

**Go**
- Files `snake_case.go`; first-party Go tests are prefixed with `test_` (`test_*_test.go`) with a per-package `test_testmain_test.go`. Exported identifiers carry doc comments that explain *why* and often cite design-doc sections.
- Errors: `fmt.Errorf("context: %w", err)`, package sentinels (`db.ErrIntentStateConflict`, `llmpool.ErrExhausted`), SQLSTATE inspection via `errors.As(err, &pgErr)`. HTTP responses only through `writeJSON` / `writeErr` (`server/server.go:4319`).
- Cancellation: `context.Context` first everywhere; long runs use `context.WithCancelCause` plus a named `agent.AbortCause`; read it back with `agent.AbortReason(ctx)`.
- Concurrency: goroutine-per-role with `WaitGroup`/routine registry; `sync.RWMutex` over lifecycle state, `sync.Map`/`atomic` for hot counters; channel + timer debounce (800 ms planner wake) and `Task.workWake` broadcast (`waitWakeOrTimer`) instead of polling.
- Dependency injection: constructors take explicit deps; optional wiring via `Set*` methods; DB-backed overrides are package-level function variables (`agent.ToolAugment`, `agent.ToolResolve`, `agent.PromptOverride`, `agent.WrapupOverride`, ...) assigned once in `server.New`.
- Adding an external tool: a TOML manifest in `manifest/builtin/` plus a golden case under `m1nervac0nsole/tests/go/manifest/testdata/golden/` (`TestEveryManifestHasAGoldenCase` fails otherwise). Adding a DB-exposed tool: seed in `agent/toolcatalog.go`, handler stays in code.
- Adding a runtime toggle: a `setting*` constant in `server/manager.go` + row in the `settings` table, read per run.
- Prompt-cache prefix invariance: keep static system prompt prefixes ahead of `DynamicBoundary` byte-for-byte identical across consecutive `Plan()` / `Worker.execute()` calls (place dynamic per-assembly nonces, `frameLessonsBlock`, memory blocks, and timestamps after `DynamicBoundary` or in user input, and keep a non-zero cache boundary in `deferredSystem` even when `GlobalNames` is empty). Construct `agentcore.Options` (including `MaxToolOutputChars`) through a shared `baseAgentOptions` builder rather than per-role literals.
- Authorized-scope guidance: align `agent/prompt.go` (`systemPromptGuidance`) with `m1nervac0nsole/skills/` authorized verification workflows so scope and intercept rules govern execution without blanket refusals.

**Frontend**
- All backend access goes through `web/src/lib/api.ts` + `web/src/lib/types.ts`; never fetch ad hoc from components.
- Polling & lifecycle: pause polling intervals when `document.hidden` is true, stop polling on terminal task/run states, and keep polling owned by a single container component (e.g. `TaskDetailInner`) rather than duplicating across tabs/cards. Reuse `useConversationTail` and `<TablePagination>` instead of local tail-polling or manual pagination footers.
- App Router groups `(auth)`, `(main)`, `(external)`; local state hooks + localStorage; shadcn/radix components; Biome formatting (2 spaces, 120 cols, double quotes, organized imports) -- `src/components/ui` and `src/components/calendar` are excluded from lint.
- English-only UI: one catalog `web/messages/en.json`. Strings that must *match* non-English input (legacy intercept prefixes, seeded names, quota markers, mention tokens, the guard's forensic framing marker) use ASCII escapes -- `\u6a21\u578b` in Go/TS, `\x{...}` for `grep -P`, `U&'...'` in SQL -- so the source stays pure ASCII while the compiled value is unchanged.
- Appearance is fixed: there are no theme, preset or font preferences or generators, and only the sidebar open/closed state remains configurable.

## Important Files

- `m1nervac0nsole/cmd/m1nervac0nsole/main.go`, `server/server.go` (route table at `Handler()`), `server/engine.go`, `server/manager.go`, `server/task_llm.go`, `server/manifest_tools.go` -- process wiring, orchestration semantics, and manifest tool dispatch.
- `m1nervac0nsole/agent/planner.go`, `agent/worker.go`, `agent/tools.go`, `agent/toolcatalog.go`, `agent/assembly.go`, `agent/cancelcause.go` -- agent behavior and tool contract.
- `m1nervac0nsole/db/exploration.go`, `db/assets.go`, `db/db.go`, `db/schema.sql` -- graph invariants and migration.
- `m1nervac0nsole/db/knowledge.go`, `db/reflection.go`, `db/reflect_engine.go`, `db/scrub.go`, `agent/tools_memory.go`, `server/memory.go` -- knowledge base and reflection pool; protected by tests that prove task isolation and scrubbing, so keep those passing.
- `m1nervac0nsole/intercept/intercept.go`, `guard/guard.go`, `scope/scope.go` -- authorization boundary; treat as protected surfaces.
- `m1nervac0nsole/config/config.go` -- `config.json` + `M1NERVAC0NSOLE_CONFIG` / `M1NERVAC0NSOLE_PG_DSN` / `M1NERVAC0NSOLE_SKILL_DIR`; no built-in DSN fallback, startup fails loudly.
- `deployment/provenance.json` -- machine-written image and toolchain record; never hand-edit.
- `deployment/image-capabilities.txt` -- required guest commands/paths verified inside `./lab image-build` via `command -v`.
- `deployment/sandbox.yaml`, `deployment/guest-start.py`, `deployment/guest-export.py`, `deployment/export_traces.py`, `deployment/verify_learning.py` -- VM definition, guest supervision/export, training/DPO export, headless eval gate.
- `m1nervac0nsole/docs/system-reference.md` and `deployment/README.md` -- the as-built system and deployment references. Keep them current when behaviour changes; they are the map, not a policy.
- `graphify-out/graph.json` + `GRAPH_REPORT.md` -- prebuilt canonical root graph (generated and gitignored, absent from a fresh clone). Query with `graphify query "<question>"`, `graphify path "A" "B"`, `graphify explain "X"`; rebuild with `python3 graphify-out/build_root_graph.py build && python3 graphify-out/build_root_graph.py label` (do not recreate a separate `m1nervac0nsole/graphify-out/`).

## Runtime/Tooling Preferences

- **Go 1.26.x** (`go.mod` and the proxy module both pin 1.26.10). `CGO_ENABLED=0` everywhere; SQLite is pure-Go `modernc.org/sqlite`. No `golangci-lint`, `gofmt` gate, or `go.work`. The host toolchain is Go 1.26.10 at `$HOME/.local/go/bin` (not on `PATH`): `export PATH="$HOME/.local/go/bin:$PATH"`; the `golang:1.26` Docker image remains the fallback.
- **Node 22** for CI/web (lockfile needs >=22.22.2); npm with `package-lock.json` (lockfileVersion 3). No Bun, pnpm, yarn, or root `package.json`.
- **Python 3.13** host venv (`.venv`, uv-created) holding only `microsandbox==0.7.11`; all host/deployment scripts are stdlib-only. Guest image uses Debian bookworm `python3`.
- **PostgreSQL 16** required; **Docker** for building the guest image (`./lab image-build`; buildx is installed and `docker build` uses BuildKit); **KVM** for the microsandbox VM.
- Detections suites and the provider-proxy suite need Docker/network and are outside the default Go loop.

## Testing & QA

- **Go**: stdlib `testing` only (no testify/gomock). White-box tests stay beside their package (they call unexported functions); black-box `package foo_test` tests live in `m1nervac0nsole/tests/go/{manifest,scope,useragent,nativeproxy,config}/`. Patterns: table-driven cases with `httptest.NewRequest`/`NewRecorder`, `t.TempDir()`, `t.Setenv`, `t.Cleanup` registered first so it runs last, `pg_advisory_lock` per package (`internal/testlock`).
- **Python**: stdlib `unittest`; `tests/python/{test_lab,test_guest_start,test_export_traces,test_verify_capture,test_verify_completeness,test_verify_learning,test_install_sh}.py` (270 tests total) plus `m1nervac0nsole/scripts/benchmark/test_{drost,run_bench}.py` (17 tests) load scripts by path (`SourceFileLoader` / `sys.path`), synthesize fixtures inline, and touch no deployment state.
- **Web**: Vitest + jsdom + Testing Library; all tests live in `m1nervac0nsole/web/tests/` (188 tests across 48 files; mirrors `src/`, imports via `@/...`; `vitest.config.ts` includes only `tests/**/*.test.ts(x)`); `vi.mock` for `next-intl`, `sonner`, `@/lib/api`. RTL component tests must run `afterEach(cleanup)` (or use Vitest `setupFiles`), and pure TypeScript unit tests should use `node` environment instead of `jsdom` where possible. Go white-box tests stay beside their package because they call unexported symbols; everything that can be black-box is central (`m1nervac0nsole/tests/go/`, `tests/python/`, `m1nervac0nsole/web/tests/`).
- **Coverage**: none configured anywhere -- quality gates are pass/fail (`go vet`, `go test`, `build:static`, `biome check`, `check-doc-links.py`).
- **Verification beyond unit tests**: `python3 deployment/verify_capture.py` (host `tshark` required; drives the authenticated custom-tool test endpoint, so it needs no credential), `python3 deployment/verify_completeness.py` (nonces through HTTP, SSE, a 6 MiB body and a WebSocket, plus a keylog fixture; runs its own isolated gateway and recorder, so it needs no credential and changes no policy), and `python3 deployment/verify_learning.py` (headless pre-promotion eval gate checking `train.jsonl`, `pairs.jsonl`, `replay_manifest.json`, candidate knowledge JSONL, and offline eval regression metrics; exit codes `0` verified, `1` failed, `2` prerequisite missing).

## Traps

- **Root `.gitignore` is deny-by-default** (`/*` plus a short whitelist). Only `README.md`, `AGENTS.md`, `lab`, `deployment/`, `m1nervac0nsole/`, `.github/` and `tests/` are published; `.audit/`, `.upstream-work/`, `state/`, `exports/`, `secrets/` and the empty root `skills/` stay untracked by design; search tools honoring gitignore silently miss them -- pass `gitignore: false`.
- **Do not edit vendored/pinned trees as first-party**: `m1nervac0nsole/third_party/norma/` (nested module), `deployment/cliproxy/` (upstream clone + `core.patch`), `.upstream-work/CLIProxyAPI/` (its own `AGENTS.md`/`CLAUDE.md` are not repo policy). The norma tree carries local changes, so an SDK bump is a three-way merge (`git merge-file` with the old upstream tag as base), never a copy; upstream tests are not vendored.
- **Generated, never hand-edit**: `server/webui/dist/`, `web/out/`, `web/.next/`, `dist/`, `next-env.d.ts`, `tsconfig.tsbuildinfo`, `skills/privesc/reference/{gtfobins,lolbas}.json`, `deployment/guest-dist/`.
- **The guest runs the host build, not the image**: `lab` splits binary staleness (`guest_dist_stale`, checking compiled Go/web sources while excluding `m1nervac0nsole/{skills,docs,screenshots,scripts}`, `*.md`, and `*_test.go`) from runtime asset staleness (`dist_assets_stale`, syncing `skills/`, `guest-start.py`, and `guest-export.py` into `deployment/guest-dist/` without forcing a full binary rebuild). `lab start` mounts `deployment/guest-dist/` read-only at `/dist`, and the supervisor copies the binary and syncs skills into `/state/skills` from it. Because `lab start` only launches the supervisor when `/api/health` fails, on a healthy sandbox it updates `/dist` and leaves the running binary alone -- a binary change reaches the VM only after `./lab stop && ./lab start`. The image's baked copies are only the fallback for a sandbox created before the mount. Never swap artifacts into the guest by hand.
- **`web/.gitignore` ignores `*.sh`** inside `web/`; new scripts there are silently untracked.
- **Secrets and large local data** -- never read, print, or copy: `secrets/`, `jwt.key`, `secret.key` (the at-rest encryption key; guest `/state/m1nervac0nsole/secret.key`), `proxy-state/` (secret-bearing strace), `vpn-profiles/`, `.env`, `state/` (PostgreSQL, pcap, strace), `exports/`, `microsandbox/`, root `*.tar.gz` capture archives.
- **The at-rest key is a single point of loss.** Credential columns are AES-256-GCM `enc:v1:` ciphertext whose key is the file `<data dir>/secret.key`, not a database row; losing it loses those credentials (no rotation yet), and a key that cannot open existing ciphertext refuses startup. Guest exports skip the key file, so an export carries `enc:v1:` ciphertext without the means to open it.
- **The guard prefix is a neutral platform-control marker** (`[platform control - not target defense]` in `guard/guard.go`); the m1nervac0nsole-branded forensic string was removed and nothing checks it automatically. Keep the wording stable: agents rely on it to tell a platform block from a target-side defense.
- **Known-broken references**: `tests/run.sh` uses stdlib `unittest` (pytest is installed system-wide but is not declared anywhere). CI lives in the root `.github/` (GitHub ignores `m1nervac0nsole/.github/`); every job runs from `m1nervac0nsole/` via `working-directory`, and the `deployment-scripts` job runs the root `tests/python` suites.
- **Operational**: never start two VMs against the shared `state/` -- `./lab start` refuses while any other running `m1nervac0nsole-agentlab-*` sandbox exists; use `./lab stop` rather than a force-kill. `lab` targets the VM name at `lab:23` (also quoted in `README.md`).
