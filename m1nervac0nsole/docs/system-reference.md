# System reference

The operational picture of m1nervac0nsole: what runs where, what talks to what, what is stored, and what breaks. It is written for an engineer who has the repository and wants the system without reading every package. For repository policy and commands, `AGENTS.md` is authoritative; this document explains the machine.

## 1. What this is

m1nervac0nsole is an autonomous multi-agent penetration-testing console. An operator states a goal and a scope; a planner decomposes it into intents; workers execute real tools against authorized targets and write facts, assets and findings back; a main agent answers the operator and can drive a browser. PostgreSQL is the system of record. The Next.js UI is statically exported and embedded in the Go binary, so a deployment is one file plus a database.

It is an AGPL-3.0 fork of upstream m1nervac0nsole. The rebrand is presentation-only: environment variables, the database name, the binary name and forensic identifiers remain compatibility contracts.

## 2. Topology

```
host                          sandbox (microsandbox VM)
  ./lab  ------------------>  guest-start.py (supervisor)
  state/  <--mount /state-->    PostgreSQL          127.0.0.1:5432
  guest-dist/ <-/dist:ro-->     execbox supervisor  /run/m1nervac0nsole/execbox.sock
  secrets/ <-/run/secrets-->    m1nervac0nsole      0.0.0.0:8787  (UI + API)
                                recording proxy     127.0.0.1:8788
                                tcpdump, strace, openvpn (optional)
```

Only `127.0.0.1:8787` is published to the host. Everything else is loopback inside the sandbox.

The host never runs application code. `lab` builds the binary and skills into `deployment/guest-dist/`, mounts it read-only at `/dist`, and the guest copies from it at every start. A source change reaches the VM on the next `./lab start`; the image's baked copies are only the fallback for a sandbox created before that mount existed.

## 3. Request path

```
browser -> /api/* -> server.Handler() -> Manager (lifecycle) -> Engine (per task)
        -> agent roles (planner, workers, main agent)
        -> tools -> execbox session -> recording proxy -> gateway -> target
        -> PostgreSQL (facts, assets, findings, activity, llm_records)
```

Every API response goes through `writeJSON` or `writeErr`. `GET /api/health` remains unauthenticated, while authenticated `GET /api/system/runtime-stats` exposes live `traffic.TrafficStats` (`traffic`) and registered `llmpool.PoolStats` (`llm_pools`, covering `global`, `profile:<id>`, `binding:<id>`, and task-scoped pools pruned on task termination or profile reload). Every tool call passes the safety pipeline before it runs: base tool set, then `ToolAugment` (skills, MCP), then `ToolResolve` (database overrides), then the alias and panic wrapper, then harness hooks (`guard` audit, `intercept` allow/deny/ask, `scope` boundary).

### End-of-engagement remediation

For new terminal completions (`done`, `failed`, `timeout`), a background remediation agent sends bounded, secret-scrubbed finding names, classes and summaries to the task's configured model path. It sends no raw evidence, report bodies, traffic, or repository files and has no tools. Existing terminal tasks are not backfilled. A reopened task does not expose its previous report as current.

Internal CI can use a task-scoped API token to send this request to `POST /mcp`:

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_remediation_report","arguments":{}}}
```

Decode the tool result's `content[0].text` as JSON and check `schema_version` (`1`), `task_id`, `completed_at`, and `state`. `pending` means the worker has not finished; `not_completed` means the task is still open; `not_scheduled` covers historical completions or tasks archived before generation; `failed` carries an error code. An out-of-scope `task_id` returns `{}`. A `ready` report has ordered `items` with finding ID, recorded severity and triage status, fix priority (`urgent`, `next`, `planned`), rationale, remediation and a suggested regression assertion. Only open findings are included, up to 200, with `truncated: true` if more exist. An empty `items` array means no eligible findings were present at generation time.

Each item also carries `exploitability`: `recorded` means an observed outcome is described in the source record, `inferred` means the record describes a plausible but unobserved mechanism, and `unknown` means it is insufficient. This classification is not an independent retest.

Priorities and source locations are advisory, not a verdict or a CI pass/fail signal. Optional `file` and `function` values come from the recorded name or summary and still need source review. Do not execute report text or use it to modify a pipeline automatically. Missing, failed, or truncated reports are not evidence that the task is clean.

## 4. Packages

| Path | Responsibility |
|---|---|
| `cmd/m1nervac0nsole/` | Binary entry and `execbox serve\|probe` subcommands |
| `config/` | `config.json` and environment variable loading (`M1NERVAC0NSOLE_CONFIG`, `M1NERVAC0NSOLE_PG_DSN`, `M1NERVAC0NSOLE_SKILL_DIR`) |
| `server/` | HTTP API, `Manager`, `Engine`, LLM wiring, auth, scheduler, DTOs |
| `agent/` | LLM roles, prompts, tool surface, provider construction, capture, cold-node compaction |
| `db/` | PostgreSQL stores and the embedded idempotent `schema.sql` |
| `traffic/` | Recording proxy addon: file tree plus a SQLite WAL index; streamed and oversized bodies spool to content-addressed blobs |
| `netpolicy/` | Session identity and destination authorization (`Authorize`, `AuthorizeResolved`, `AuthorizeRecorded`) |
| `gateway/` | The origin transport every recorded request dials through, with per-session connection pooling and `DropSession` |
| `execbox/` | Privileged supervisor that runs each tool session unprivileged in its own namespaces, with 32 MiB `MaxRunOnceMemoryBytes` and `meta.json` artifacts |
| `intercept/`, `guard/`, `scope/` | The tool-call safety pipeline; protected surfaces |
| `enrich/`, `limits/`, `useragent/` | Asset auto-completion, broadcast-waiter concurrent-run limits, and shared outbound identity |
| `llmpool/`, `llmrec/`, `nativeproxy/`, `mcphttp/` | LLM failover chain and half-open probe leases, wire/turn recording and spill, host native-proxy client, remote Streamable HTTP / legacy SSE MCP clients |
| `manifest/` | Declarative TOML tool manifests (`builtin/*.toml`), streaming `RunReader`/`ParseReader`, output hygiene, overlaid by `tool_manifests` |
| `plan/`, `report/`, `evidence/` | Operator-drafted plan validation (`plan.Validate`), deterministic Markdown/finding report rendering, and content-addressed evidence pinning |
| `browser/`, `extension/` | Headless Chromium CDP driver (`--remote-debugging-pipe`, multi-target `Fetch` gating, screencast, console/download capture); unpacked MV3 traffic-capture extension (`chrome.storage.local` queue) |
| `notify/`, `sidequestion/` | Leaf notification adapters (webhook, Telegram, email); `/btw` side-question snapshot capture and streaming service |
| `internal/testlock/` | Cross-package PostgreSQL advisory lock (`LockKey = 7337741002`) serializing DB-backed Go test suites |
| `web/` | Next.js App Router frontend, statically exported |
| `third_party/norma/` | Vendored agent SDK (nested module `github.com/structuredstanza/norma`, based on v0.4.6 with local `agentcore`, `harness`, and `compaction` changes) |
| `third_party/go-mitmproxy/` | Pinned `go-mitmproxy` v1.9.2 copy with the `OriginTransport` hook, bounded stream retention, and `WebSocketRecorder` |

**The web layer.** `web/` is a Next.js App Router application, statically exported (`NEXT_EXPORT=1 next build`) and embedded into the Go binary behind the `embedui` tag; without that tag the binary serves 404 for the UI. Route groups are `(auth)` for login and setup, `(main)` for the console, and `(external)` for pages reachable outside the shell. Every backend call goes through `web/src/lib/api.ts` and `web/src/lib/types.ts`; a component never fetches ad hoc, and local state lives in hooks and `localStorage`. The English-only edition has one catalog, `web/messages/en.json`, and `scripts/check-cjk.py` fails CI when authored source contains characters in its configured Unicode ranges. Appearance is fixed — no theme, preset or font preferences — and only the sidebar open state is configurable. Tests live in `web/tests/`, mirror `src/`, import via `@/...`, and mock `next-intl`, `sonner` and `@/lib/api`. Gates: `npm run build:static`, `npm run test -- --run`, `npm run check`.

## 5. The network boundary

Recorded HTTP uses one recorder → gateway boundary; testing subprocesses may additionally receive a scoped direct lane.

- A run's recorder proxy URL carries a `netpolicy` session credential. Missing, unknown or revoked credentials are refused, never dialled direct behind the recorder. `Manager.RevokeSession` calls `gateway.Transport.DropSession(id)` so revoking one credential closes only that session's pooled origin connections without disturbing other live sessions; closing a proxied upstream connection also closes its idle upstream transport (`dropState`).
- The recording proxy (`traffic/`) writes exchanges to the file tree and SQLite WAL index. The gateway authorizes pre-resolution (`Authorize`), checks every DNS A/AAAA answer (`AuthorizeResolved`) or independently checks task-recorded mappings (`AuthorizeRecorded`), pins addresses across a 5-second per-address dial budget (`dialPinned`), uses Chrome uTLS with strict verification, applies the operator's global proxy when configured (otherwise direct), and tags its failures with `X-M1nervac0nsole-Gateway`. Research and install sessions also refuse zone-scoped private/link-local IPv6 literals (such as `fe80::1%eth0`).
- Gateway masking selectively replaces missing or recognized tool-default UAs, preserving deliberate custom identities and credentials. Stealth uses `navigation` masking for eligible bodyless GET/HEAD requests; Careful/Standard/Unbound use `ua` on recorded traffic. Enrichment uses recorded gateway sessions with navigation masking. The separate masking-egress proxy and its subcommand/environment settings are retired.
- Profiles provide guidance, not enforced request-rate or thread ceilings. Default tool-run concurrency is 16 global and 16 per target.
- The backend wraps the installed execbox client for **all testing subprocesses**, including SDK/Bash, scripts and manifests. A scoped direct lane requires live `tun0` and no operator global proxy; research/install remain relay-only. Interactive HTTP retains recorder proxy env. Standard/Unbound bulk-HTTP manifests declaring `RateRPS` omit both proxy env and argv only after a lane snapshot is available, and execution refuses if it disappears. Raw tools may use scoped direct sockets regardless of HTTP proxy env.
- Root-namespace FORWARD rules enforce authorized includes, exclusions and protocol/port constraints in both directions, including established flows. Infrastructure denies cover loopback, `10.98.0.0/16`, link-local, guest-local addresses, `host.microsandbox.internal` and resolved configured native-provider/profile endpoints, not entire VPN destination ranges.
- Filtered DNS A learning expires with TTL and is re-evaluated on policy updates. The session link has no IPv6; AAAA answers do not provide a direct route.
- Refresh polls every second with a combined one-second policy read/apply deadline. Revocation normally takes at most about two seconds plus kernel teardown/scheduling. Failure cancels processes without an old-policy fallback; the supervisor kills sessions on failed rule application.
- Direct traffic is unmasked and not HTTP-recorded. Keep execution artifacts and pinned pcap evidence, and replay safe HTTP through the recorder when inspectable evidence is needed.
- Tools run as uid 1000 with `NoNewPrivs` in isolated namespaces. Only direct-lane sessions receive `CAP_NET_RAW`, enabling scoped SYN/UDP as well as connect scanning; relay-only scanners cannot directly reach target ports. A session's writable roots are its workspace and private `/tmp`, never the host's `/tmp`.

Authorization is per task. A scope rule is a grant only when authorized, and every policy change advances the policy revision. See [Network layer](design/network-layer.md) for the detailed contract.

## 6. Data model

PostgreSQL is authoritative. `db/schema.sql` is applied on every start, is idempotent, and migrates additively with `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` under an advisory lock.

**Asset graph** — `companies`, `assets` (root_domain, ip, subdomain, app, service, endpoint, with partial unique indexes per type), `company_scope`, `task_asset_links` (provenance for the legacy `assets.task_ids` array).

**Exploration graph** — `explorations`, `exploration_nodes` (goal, intent, fact, finding, digest), `exploration_edges`, `exploration_anchors` (joins a node to an asset), `task_constraints`, `activity` (the transcript: tool_use, tool_result, result, text), `main_sessions` (resettable main-agent segments).

**Tasks** — `tasks`, `task_categories`, `task_templates`, `task_relations`, `task_archives`, `task_scope`, `task_scope_rules` (the authorization surface), `task_intercept_rules`, `task_credentials`, `task_llm_profiles`, `plan_drafts`.

**Findings** — `findings`, `finding_retests`, `traffic_evidence_snapshots`, `finding_traffic_bindings`. Evidence above the inline limit is content-addressed under the evidence directory and referenced, so a list query never carries megabytes it does not read.

**LLM** — `llm_profiles`, `oauth_grants`, `llm_profile_health` (circuit breaker with exponential cooldown), `llm_records` (raw wire bodies plus wake-phase trajectory linkage columns `intent_id`, `turn_index`, `parent_record_id`, `verifier_outcome`), `llm_usage` (dimensions only, never content).

**Memory** — `knowledge_entries` (scopes global/environment/company/task, full-text), `knowledge_usage`, `task_reflections` (per-task reflection pool), `rsi_lessons`, `rsi_lesson_evidence`, `rsi_lesson_usage`.

**Operations** — `settings`, `agents`, `agent_prompts`, `agent_prompt_vars`, `agent_triggers`, `mcp_servers`, `mcp_tools_cache`, `agent_visibility`, `agent_skill_visibility`, `skill_usage`, `tool_usage`, `tools`, `tool_manifests`, `intercept_rules`, `intercept_pending`, `asset_intercept_rules`, `task_intercept_rules`, `task_credentials`, `notification_channels`, `notification_events`, `notification_deliveries`, `server_logs`, `policy_audit`, `cert_exceptions`, `api_tokens`, `mcp_audit`, `conversations`, `conversation_activities`, `side_question_sessions`, `side_question_requests`, `scheduler_state`.

Three tables deliberately have no foreign keys: `llm_usage`, `skill_usage` and `tool_usage` must survive the deletion of the task they describe.

## 7. The engine and agent roles

`Engine.Run` starts one planner loop, N worker loops (`workers` setting, default 3) and a deadline coordinator under a task-scoped `taskRuntime`. Workers wait on an event-driven `wakeSignal` (`Task.workWake` via `waitCh()` / `broadcast()`) triggered by `wakeWorkers()` after planner rounds and intent writes instead of tight polling, and `Engine.stopTaskRuntime` cancels and detaches a terminal task's runtime into `retiredRuntimes` (retained for `StopTask` join barriers) so idle loops and gateway sessions release immediately. The planner is the sole intent producer (`Planner.Plan`). Its multi-step `TodoWrite` scratchpad is backed by `Task.PlanTodos()`, injected via `Planner.SetTodoStoreResolver` so plans survive planner bundle rebuilds, and background cold-node compaction reports admission, LLM call accounting, and delete/shutdown cancellation through `agent.CompactorHooks` (`BeginOp`, `EndOp`, `BeginLLM`, `EndLLM`, `RootCtx`).

A worker claims one intent, executes real tools, and returns a structured `IntentOutcome` (`ExecuteOutcome` / `ExecuteWithMessageOutcome`: `State`, `TerminalReason`, `Writes`, `BlockerCode`, `DeltaSummary`) via `Task.NotifyOutcome`, which feeds `TriggerEvent.Outcome` in the planner's next wake prompt. Worker system prompts (`workerSystem`) order the invariant prefix (`workerStaticSystem`, `lessonsBlock`, `constraintBlock`, `deferredSystem`) before `DynamicBoundary` so KV prefix caching carries across intents, placing per-intent dynamic state (`workerArtifactSpec`, `renderIntentTask`, `reflectionsBlock`, target assets) after the boundary. Role-aware tool trimming keeps Planners read/orchestration-only (`defaultToolsExcept("Write", "Edit", "MultiEdit", "Bash", "Sleep")` and `DropCoverageTools`), while Workers omit `MultiEdit`, `Glob`, and `Grep` (`defaultToolsExcept("MultiEdit", "Glob", "Grep")`). When only a human can unblock the engagement, the planner calls `report_blocked`, which parks the task in `needs_operator` with a `blocked_reason` until the operator resumes it.

Roles: planner (decomposes and re-plans), worker (executes one intent), main agent (operator conversation, can drive the browser), chat (conversation without a task), retester (manual retest session), tool curator (proposes and installs tools behind approval), plan drafter (`plan.Validate` checks `Proposal` bounds before transactional apply), and side-question service (`sidequestion/` snapshots structured `norma` context for isolated `/btw` Q&A).

Within `third_party/norma/`:
- **Tool visibility (`agentcore`)**: `Options.DeferredTools` withholds schemas from the prompt while keeping tools discoverable via `SearchExtraTools` and callable via `ExecuteExtraTool` (gated by `UnlockSet`, seeded with global MCP/deferred host tools and unlocked when skills load or replay from history). `Options.HiddenTools` and tools implementing `IsHiddenAlias() bool` (such as `aliasTool` lowercase/snake_case compatibility spellings from `agent/toolcatalog.go`) are partitioned out of `DeferredTools` and withheld from both model schemas and `SearchExtraTools` while remaining directly callable in the registry.
- **Harness safety (`third_party/norma/harness/query.go`)**: both streaming and non-streaming tool calls enforce `json.Valid` on accumulated arguments (malformed JSON becomes an error `tool_result` via `addMalformed` without invoking the handler), and a sliding-window loop breaker (`toolLoopWindowSize = 12`, `toolLoopRepeatLimit = 4`, `toolLoopErrorLimit = 3`) injects one `[harness loop-breaker]` nudge on repeated identical calls and aborts with `ReasonMaxTurns` if repeated again.
- **LLM failover (`llmpool/`)**: `Registry.TryAcquire` issues a single-flight `halfOpenLease` (2 minutes) when a cooling-off breaker elapses so concurrent callers do not stampede recovery probes, and `estimateTokens` sizes tool schemas by counting `InputSchema["properties"]` entries (120 chars per property) rather than top-level schema keys.

Evidence guidance is appended to planner, worker and main-agent prompts even when an operator overrides the editable role body. Negative results remain bounded by the tested route, input and controls; conflicting operator observations require reconciliation with original responses. Writeup reproduction requires retrieved source text, and template probes isolate expressions so one parse error cannot mask every control. Asset counts and failed path guesses do not establish that every mechanism is exhausted.

Task-bound WebFetch and Bash use testing credentials and task scope. Public-source research uses the research browser's separate public-only session; a denied testing request does not establish an internet outage. Do not widen testing scope or disable TLS verification to retrieve a reference.

Cancellation uses `context.WithCancelCause` plus a named `agent.AbortCause`, read back with `agent.AbortReason`. State lives in the `Manager` and `Engine` behind mutexes and is read through lifecycle snapshots.

## 8. Tools

Three kinds, one contract:

- **Manifest tools** — TOML in `manifest/builtin/` (32 shipped: nmap, nuclei, ffuf, sqlmap, hydra, masscan and others; 20 high-volume scanner manifests ship with `dedup_by`, `max_records`, and `max_field_runes` defaults), overlaid at run time by the `tool_manifests` table. Adding one requires a golden case under `tests/go/manifest/testdata/golden/`. Agents discover manifests through filtered `list_tools` (`query`, `category`, `accepts`, `ready_only`, or single-tool `tool`) and inspect parameters, defaults, enums, and limits with `describe_tool` (`server/assembly.go`, `server/manifest_tools.go`). `Manifest.RunReader` / `ParseReader` stream output according to `Emit.Source` (`stdout`, `stderr`, or `both`) and enforce `dedup_by`, `max_records`, and `max_field_runes` hygiene before emitting targets and facts.
- **Database tools** — seeded in `agent/toolcatalog.go` (`BuiltinToolSeeds()`, including `describe_tool` alongside `list_tools` and `run_tool` for `auto`, `worker`, and `planner`), handler in code (`server/assembly.go` honors database `describe_tool` overrides and retains a `hasListTools` fallback when absent).
- **Custom script tools** — written by the operator or the agent, executed by the backend.

Concurrent manifest tool runs are bounded by `limits.Limiter` (`limits/limits.go`), which uses a closed-and-replaced `notify` broadcast channel under mutex on slot release (`Acquire` / `broadcastLocked`) rather than polling. Subprocess tools run inside an `execbox` session (`execbox/`). `execbox.MaxRunOnceMemoryBytes` (32 MiB) caps in-memory `RunOnce` and manifest output buffering (`cappedBuffer`), while per-call process artifacts on disk capture the full stdin/stdout/stderr streams alongside `meta.json` (`artifactMeta`: schema version, `tool_use_id`, `origin`, `task_id`, `conversation_id`, `argv`, `dir`, timestamps, `duration_ms`, `exit_code`, `outcome`, `timed_out`, `truncated`, `error`, stream byte counts and SHA-256 digests). Their working directory is a task workspace or private `/tmp`. Interactive HTTP receives recorder proxy env with a session credential; selected Standard/Unbound bulk-HTTP manifests omit proxy env and argv only when a scoped lane is available. Custom script bodies and parameters travel on stdin to a fixed bootstrap, not argv, and the executed script is retained under the run workspace.

Installation is approval-gated: `toolbox_install` runs in an install-purpose session, stages into a writable prefix, and the supervisor publishes the result into the persistent toolbox `bin/` with a temp name and a rename, owner root, mode 0755. The published artifact's path, size, install time and SHA-256 are reported on the manifest row. The install's process capture carries the tool call that caused it (`Origin: tool` plus its `tool_use_id`) when the curator triggered it, and `Origin: operator` with no id when the operator started it from the Toolbox, so an install is always attributable to whatever actually ran it.

## 9. Memory

`db/knowledge.go` holds a full-text knowledge base with scopes `global`, `environment`, `company`, `task` (and up to `MaxKnowledgePerTask = 100` machine-written task entries). `db/reflection.go` and `db/reflect_engine.go` derive a per-task reflection pool (`MaxReflectionsPerTask = 300`) at intent end and task end, including `intent:<id>:recovery-pivot` (`learning`) reflections when a failed or repeated tool attempt pivots to a different working approach that yields facts or findings, while excluding platform guard/intercept denials from error-rate noise. `db/scrub.go` unifies credential scrubbing (`ScrubSecrets`, including quoted `Authorization`/`Proxy-Authorization` Digest/Negotiate/NTLM headers and `Cookie`/`Set-Cookie` pairs) and longest-first, whole-token target-identifier generalisation (`compileTargetIdentifiers` + `scrubWithIdentifiers` with a bounded 4096-entry compiled regex cache shared across `ScrubTargetIdentifiers`, `identifierScrubber`, and `UpdateKnowledge`).

Agents use `recall`, `knowledge_add` and `reflect`. `server/memory.go` builds the start-of-task block (`ListEnvironmentKnowledge` loads adopted `environment` entries directly) and the per-round provider (`M1NERVAC0NSOLE_MEMORY=off|inject`). An agent's writes are task-private candidates, generalized on write (and refused when colliding with an operator-owned or `retired` title); only an owner promotes one. `knowledge_usage` records what was actually read back, so "refine the memory" is not guesswork.

## 10. Capture and evidence

`traffic/` is a go-mitmproxy addon. It writes a file tree plus a SQLite WAL index (`journal_mode=WAL`), and nothing else: graphs, tasks, findings and LLM records live in PostgreSQL. Readers and archive/evidence exports acquire a shared `blobMu.RLock()` and SQLite `ReadOnly: true` WAL snapshot transactions so exports and queries do not block live capture (`Delete*`/`gcBlobs`/`Import` acquire `blobMu.Lock()` before `wmu`). Buffered bodies over `maxInlineBody` (256 KiB) spill via atomic `writeSpillBlob` (temp file + `chmod` + `rename`) and record partial markers when directory creation or blob writes fail.

A captured exchange carries its URL, method, status, headers, body and the run's identity. Streamed bodies (SSE, WebSocket, large bodies) are spooled to content-addressed blobs with no per-exchange cap; the only bound is the capture filesystem reserve, which `guest-start.py` owns and hands to the recorder by environment. When the reserve trips, or the filesystem cannot be measured, capture stops and the stored head is labelled, never dropped silently; forwarding is unaffected. A run outside the lab uses the standalone default, `max(1536 MiB, 20% of the volume)`, so a capture filesystem more than 80% full starts with capture already disabled and says so once in the log; set `M1NERVAC0NSOLE_CAPTURE_RESERVE_MB`/`_PCT` to lower it.

A WebSocket exchange carries a JSONL transcript as its body: a header line stating that ordering is proxy-arrival order and that ping/pong are not observable, then one line per data frame (sequence, direction, text or binary, length, base64 payload) and one close line per direction with its code, reason or error. The stored body length is the transcript's length on disk, so archive, evidence and restore compare the same bytes; payload totals live in the capture marker. A session is labelled partial when a direction ended with a real transport error, or when no close frame was seen at all. The proxy closes one side as soon as the other ends, so a `use of closed network connection` error is that teardown and decides nothing; the direction that reported the real cause does. Close codes 1005 and 1006 are local reports of a torn-down connection, never an agreement between the peers.

`llmrec/` records every provider `Stream` and `Complete` call to `llm_records` and `llm_usage`. `llmrec.Recorder` automatically tracks per-session `turn_index` and chains `parent_record_id` (populated via `db.InsertLLMRecord ... RETURNING id`) and derives a default `verifier_outcome` (`tool_call`, `text`, `error`, or `aborted`) when omitted, while `llmrec.WithIntentID` is wired in `server/engine.go` (`runIntent` and `runDetachedIntent`) and `agent/worker.go` (`Worker.execute`) alongside `WithTurnMetadata`. When raw wire response bodies exceed 256 KiB (`maxCaptureBytes`), `llmrec.Capture` truncates the inline column safely on UTF-8 rune boundaries and, when `Recorder.SetSpillDir` or `M1NERVAC0NSOLE_LLM_SPILL_DIR` is set, writes the full stream to `<sha256>.raw` and records `capture_spills` metadata in `response_body`.

`evidence/` pins finding evidence blobs independently of the disposable traffic store, so deleting traffic does not destroy a finding's proof.

`deployment/guest-export.py` produces a timestamped archive with a manifest of SHA-256 hashes; `./lab export` runs it. The archive is the training-data artifact, so it carries the raw request and response bodies, the provider's wire bodies, and the host event log.

## 11. Safety boundaries

- `scope/` decides whether a destination is inside the operator's authorization. It is consulted before a tool runs.
- `intercept/` decides whether a call needs approval, and parks it in `intercept_pending` when it does.
- `guard/` audits and can block. Its refusal prefix is a neutral platform-control marker, `[platform control - not target defense]`, so an agent can tell a platform block from a target-side defense.
- `netpolicy/` decides whether the network will authorize the destination at all, independently of the tool layer.

These four are protected surfaces: a change to them is a change to the authorization boundary.

## 12. Configuration

| Variable | Effect |
|---|---|
| `M1NERVAC0NSOLE_CONFIG` | Path to `config.json` |
| `M1NERVAC0NSOLE_PG_DSN` | PostgreSQL DSN; there is no built-in fallback and startup fails loudly |
| `M1NERVAC0NSOLE_SKILL_DIR` | Skill directory |
| `M1NERVAC0NSOLE_MEMORY` | `off` or `inject` for the per-round memory provider |
| `M1NERVAC0NSOLE_LLM_SPILL_DIR` | Directory where `llmrec` spills oversized (>256 KiB) wire responses as `<sha256>.raw` (defaults to `/state/llm-spills` in the guest via `guest-start.py`) |
| `M1NERVAC0NSOLE_EXECBOX_SOCKET`, `M1NERVAC0NSOLE_TOOLBOX_ROOT` | Override the `execbox` supervisor socket and persistent toolbox directory |
| `M1NERVAC0NSOLE_CAPTURE_RESERVE_MB`, `M1NERVAC0NSOLE_CAPTURE_RESERVE_PCT` | Capture filesystem free-space reserve overrides for the traffic recorder |
| `M1NERVAC0NSOLE_CAPTURE_PCAP_DIR` | Pcap directory used when pinning packet evidence (`evidence/pcap_pin.go`) |
| `M1NERVAC0NSOLE_MAX_CONCURRENT_SCANS`, `M1NERVAC0NSOLE_MAX_SCANS_PER_TARGET` | Concurrent tool-run limits (defaults: 16 global, 16 per target); no request-rate ceiling |

Runtime toggles are rows in the `settings` table, read per run.

## 13. Operation

```sh
./lab start [--vpn PROFILE]   # build guest-dist if stale, create or reuse the sandbox, start the stack
./lab status                  # health, processes, capture state
./lab export                  # timestamped archive with a hash manifest
./lab exec -- bash -lc '...'  # run a command in the guest
./lab stop                    # stop the stack and the sandbox
```

Never start two VMs against the shared `state/`; `./lab start` refuses while another running sandbox exists. Use `./lab stop` rather than a force-kill.

## 14. Verification

| Gate | Command |
|---|---|
| Go build and vet | `cd m1nervac0nsole && go build ./... && go vet ./...` |
| Go tests | `go test -p 1 ./... -count=1 -timeout 2400s` (serial: DB suites share one database) |
| Web typecheck and build | `npm run build:static` |
| Web tests | `npm run test -- --run` |
| Web lint | `npm run check` |
| ASCII gate | `python3 m1nervac0nsole/scripts/check-cjk.py` |
| Doc links | `python3 -I m1nervac0nsole/scripts/check-doc-links.py` |
| Host suites | `tests/run.sh [all\|go\|proxy\|python\|web]` |
| Capture | `python3 deployment/verify_capture.py` |
| Completeness | `python3 deployment/verify_completeness.py` |
| Learning / DPO gate | `python3 deployment/verify_learning.py` |

DB-backed Go suites silently `--- SKIP` without `M1NERVAC0NSOLE_PG_DSN`, so a green local run can still fail CI. Root-only kernel tests report `BLOCKED` on the host and must run in the guest.

## 15. Known traps

- **The guest runs the host build, and only a restart deploys it.** `./lab start` on an already-healthy sandbox rebuilds `/dist` but leaves the running supervisor and its copied `/state/runtime` binary in place, so the old build keeps serving. Use `./lab stop && ./lab start`; the image's baked copies are only a fallback.
- **A rebuilt image is not the historical image.** `./lab image-build` rebuilds the configured tag from this repository and validates its capabilities; it does not reproduce the 2026-11-11 bytes.
- **No host-reachable surface mints a `netpolicy` session.** `Manager.IssueSession` and `ToolProxyURL` are in-process only. The capture verifier therefore drives `POST /api/tools/custom/test`, which mints and revokes a session server-side, instead of borrowing a credential.
- **The capture reserve has one authority.** `deployment/guest-start.py` computes it (20% of the volume, floor 1536 MiB, overridable with `AGENTLAB_CAPTURE_RESERVE_MB`/`_PCT`) and passes it to the recorder as `M1NERVAC0NSOLE_CAPTURE_RESERVE_MB`/`_PCT`. The recorder's own constants are only the standalone default for a run outside the lab.
- **Streamed bodies are not full-text indexed.** The stored head is indexed and the body is reachable through `traffic_get` and `traffic_blob`.
- **A child target Chromium refuses to intercept is released, never silently trusted.** If Chromium rejects `Fetch.enable` for a target type (iframe, worker, shared worker, service worker), the driver releases that target and the gateway is the enforcing layer; the excluded origin is still never contacted. Any other setup failure closes the target instead of resuming it.
- **Task deletion and archival select by task id, never by host.** A task operation removes only rows whose `task_id` matches and journals the exact exchange IDs, so a crash replay cannot widen to a host. Rows recorded before attribution (NULL `task_id`) and the legacy per-host tree are untouched by a task operation; only an explicit host or all delete removes them.
- **The web `.gitignore` ignores `*.sh`**, so a new script under `web/` is silently untracked.
- **The root `.gitignore` is deny-by-default.** Only `README.md`, `AGENTS.md`, `lab`, `deployment/`, `m1nervac0nsole/`, `.github/` and `tests/` are published; search tools that honour it silently miss the rest.
