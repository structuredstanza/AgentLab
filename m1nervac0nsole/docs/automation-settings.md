# Automation settings

Deterministic behaviour in m1nervac0nsole is controlled by operator settings rather than by model decisions. Each setting is a row in the `settings` table, read per run by the code that owns the behaviour, and exposed through `GET /api/settings` and `PUT /api/settings`. The registry in `server/settings_automation.go` (`automationSettings` and `automationSettingsPayload`) renders the effective value for the API; a value that is absent or unreadable falls back to the default listed below.

`PUT /api/settings` validates every automation key present in the body before it writes any of them (`applyAutomationSettings`), so one out-of-range value rejects the request and leaves the other automation keys unchanged. A change applies from the next planning round, worker run or tool call; no restart is required. The engine, agent and server read the row again each time, so an operator can turn an automation off while a task is running.

## Settings

| Key | Default | Accepted | Effect |
|---|---|---|---|
| `tool_results_auto_persist` | on | bool | A manifest run (`run_tool`, or a recon-chain step) writes the assets and facts it parsed into the task's exploration graph. Off, the tool output says `not persisted` and the parsed rows exist only in the result. `server/manifest_tools.go` (`persistManifestResult`). |
| `tool_rate_default_inject` | on | bool | When a manifest declares a throughput parameter and the model omitted it, fill it from the task's speed profile. An explicit value is never overridden. `server/manifest_tools.go` (`rateDefault`). |
| `intent_dedup_mode` | `soft` | `off`, `soft` | `soft` refuses a new intent whose anchor set and summary duplicate a live intent (open, running or exhausted) unless the call passes `override_duplicate`. `off` disables the gate. `agent/tools.go` (`intentDedupMode`, `addOneIntent`). |
| `planner_stall_rounds` | `2` | 0-50, 0 disables | After this many consecutive planner rounds that add no intent and leave no active intent, the task is parked `needs_operator` with a stall reason. `server/engine.go` (`zeroProgressLimit`, `checkZeroProgress`). |
| `idle_watchdog_heartbeats` | `3` | 0-50, 0 disables | A task that is running, has no intent in flight, still has open intents and has been inactive for this many planner heartbeats gets one forced planning round; still idle a full window later, it is parked `needs_operator`. `server/engine.go` (`idleWatchdogLimit`, `idleWatchdog`). |
| `churn_intercept_threshold` | `0` | 0-100, 0 disables | Refuses a new intent anchored to an asset that already carries this many exhausted intents. `db/exploration.go` (`ChurnInterceptThreshold`, `checkChurnGate`). |
| `report_auto_generate` | on | bool | At task completion, render the Markdown report from findings, coverage and uncovered assets, store it as the task's report artifact and include it in the archive package. `server/report_artifact.go` (`generateTaskReport`). |
| `knowledge_auto_promote_uses` | `0` | 0-1000, values below 2 do nothing | Promotes a task-scope candidate to company scope once the same normalised title appears in the usage ledger of at least this many distinct tasks. The promotion goes through the normal hygiene checks and needs the originating task to belong to a company; a refused candidate stays queued. `server/manager.go` (`autoPromoteKnowledge`), `db/knowledge.go` (`PromoteWellUsedCandidates`). |
| `plan_auto_apply` | off | bool | Applies a freshly drafted plan when validation reports no errors and the proposal adds no scope inclusion. A draft that widens scope or needs a fix stays for the operator. `server/plan_api.go` (`autoApplyPlanDraft`). |
| `recon_chain_enabled` | off | bool | When a task observes an open HTTP-capable port, run `httpx` then `whatweb` against it once, under a fresh task session and a 10-minute overall timeout. The dedup set is bounded and resets past 4096 entries. `server/manifest_tools.go` (`observeOpenWebPort`, `runReconChain`). |
| `scope_auto_include_subdomains` | off | bool | Adds and authorizes one `include` rule for a discovered subdomain whose root domain the task already authorizes. The approval is audited as `rule:scope_auto_include_subdomains`, so an automatic grant is attributable. `server/manifest_tools.go` (`autoApproveScope`). |
| `intent_priority_mode` | `model` | `model`, `derived` | `derived` ranks the frontier by the model priority plus an evidence bonus (50 for a confirmed finding, 20 for a confirmed fact with observed confidence) minus 5 per exhausted sibling on the same asset, capped at 25. The stored priority is not changed. `db/exploration.go` (`IntentPriorityMode`, `rankDerived`). |
| `stagnation_close_repeats` | `0` | 0-100, 0 disables | A direction that already ended this many intents with no new fact or finding stops being dispatchable: new intents in it are refused and open ones are closed `stopped` with a reason. `db/exploration.go` (`StagnationCloseRepeats`, `checkStagnationGate`), `server/engine.go` (`closeStagnantDirections`). |
| `auto_resume_probe` | off | bool | Every minute, probe the TCP `unblock_probe` a parked task recorded through `report_blocked`. The destination is authorized against the task's own policy; on a successful connection the task resumes through the operator resume path and records an activity line. Failures change nothing. `server/unblock_probe.go` (`runUnblockProbeLoop`, `probeBlockedTask`). |
| `untrusted_boundary` | on | bool | Frames target- and agent-derived tool output as data inside nonce-tagged markers. See [Untrusted-data envelope](untrusted-data-envelope.md). `agent/untrusted_boundary.go`. |
| `budget_enforce` | off | bool | Enables hierarchical token and turn budgets. `server/engine.go` (`budgetFor`). |
| `budget_task_tokens`, `budget_task_turns` | `0` | integer; 0 = unlimited | Task-level caps. Tokens count input plus output; turns count metered LLM calls. `agent/budget.go`. |
| `budget_intent_tokens`, `budget_intent_turns` | `0` | integer; 0 = unlimited | Caps for one worker intent, further limited by what the task has left above its wrap-up reserve. `agent/budget.go` (`EffectiveBudget`). |
| `tool_rag` | off | bool | Projects the agent's already-bound tool list by lexical relevance to the task goal (and, in a worker run, the intent summary). It only removes tools; it cannot add an unbound tool or change a schema. Catalogues smaller than 20 tools are passed through whole. `agent/toolrag.go`. |
| `tool_rag_top_k` | `12` | 1-64 | Non-core tools kept by the projection. Core tools (`record_fact`, `insert_assets`, `report_finding`, `list_findings`, graph reads, `add_intent`, `steer_work`, `prove_goal`, `goal_met`, `knowledge_lookup` and the other entries in `toolRAGCore`) are always kept and do not count against the cap. |

## Budget behaviour

`budget_enforce` off is the default and creates no ledger. With it on, each task's remaining budget is computed as its configured task cap minus spend recorded in `llm_usage`; an intent's effective budget is the smaller of its own cap and the task's remaining budget above the wrap-up reserve (5% of the task budget, with a 20,000-token and 2-turn floor). Spend is restored from `llm_usage` once per process start, so a restart does not refund consumed budget.

Reaching the task ceiling ends the task as a normal `done` stop with the named abort cause `task_budget_exhausted`; reaching an intent ceiling cancels that run with `intent_budget_exhausted` and settles it exhausted. Every task and intent has an activity line and a trace naming the cause; facts and findings already written are kept. `server/engine.go` (`budgetBlocked`, `finishTaskBudgetExhausted`, `startIntentBudgetWatch`).

## Failure and edge behaviour

- A setting the owning code cannot read, or a value outside its accepted set, falls back to the default; it is never treated as a stricter gate the operator did not ask for. `churn_intercept_threshold` and `stagnation_close_repeats` are explicit examples (`ChurnInterceptThreshold`, `StagnationCloseRepeats`).
- The close-time automations (report generation, knowledge drafting and promotion, lesson and reflection derivation) are best-effort, bounded and log-only; they cannot fail the status update that triggered them.
- An automatically applied plan, a scope include, a recon chain run and a knowledge promotion each write an audit or activity record, so an automatic action is attributable rather than anonymous.
- Turning `tool_rag` on with `tool_rag_top_k` below the number of bound non-core tools can withhold a tool the agent would otherwise see. The core set is the escape hatch; `list_tools` and `describe_tool` remain able to describe a withheld manifest.
- `auto_resume_probe` can only resume a task whose planner recorded a probe. A task parked for another reason is not probed.

## File anchors

- `server/settings_automation.go` - registry, rendering and per-key validation.
- `server/engine.go` - planner stall, idle watchdog, budget enforcement and stagnation closure.
- `server/manifest_tools.go` - result persistence, rate default injection, recon chain and subdomain auto-approval.
- `db/exploration.go` - derived intent priority, churn gate and stagnation gate.
- `server/report_artifact.go`, `server/plan_api.go`, `server/manager.go`, `server/unblock_probe.go` - report generation, plan auto-apply, knowledge promotion and unblock probing.
- `agent/tools.go`, `agent/budget.go`, `agent/toolrag.go` - duplicate gate, budgets and tool relevance projection.
