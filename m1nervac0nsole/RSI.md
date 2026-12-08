# Recursive self-improvement in m1nervac0nsole

Status: measurement and shadow memory only. There is no harness search, no
automatic adoption, and no self-modifying code in this repository.

This file defines the contract any future harness-optimization work must meet,
so the first experiment cannot quietly become an unguarded rewrite loop.

## The three loops

| loop | object | state |
|---|---|---|
| A. within a task | planner, worker, retester, adversarial gate | exists |
| B. across tasks | evidence-gated lessons from closed tasks | adopted-only injection, default off (PR #104) |
| C. on the harness | prompts, skills, tool guidance | **not built**; this is its contract |

Loop A produces task gain. Loop B is meant to produce retained gain: a lesson
must survive a closed task and change a later one. Loop C is the only loop that
can produce improver gain, and it is the only one that can silently damage the
product, which is why it goes last.

## Loop C contract

Any PR that proposes, probes, or adopts harness edits must satisfy all of:

1. **Live tasks propose, benchmarks adopt.** A successful bounty task can
   generate a candidate lesson or edit, but it can never be the evidence for
   adoption. Adoption requires held-out benchmark runs, because a live task is
   unreproducible and contaminated by its target.
2. **Owner approval per adoption.** The loop may prepare a proposal branch and
   show the diff. It may not change the active prompt. Adoption is one explicit
   owner action, like a baseline pin.
3. **Immutable surfaces.** The following are never in the search space:
   the adversarial and quality gates, scope and authorization checks,
   prompt-injection defenses, tool allowlists, and the code-owned prompt tails
   (traffic tools, artifact rules, lesson block). Only the editable prompt body,
   skill markdown, and tool descriptions can be proposed.
4. **One-step rollback.** Every adopted prompt change is a new
   `agent_prompts` version, so rollback is a pointer change. Skills are files
   under git; no adoption may bypass review.
5. **Flag off by default.** The loop runs behind a feature flag. Turning it on
   requires an owner decision, and the flag is checked per run.
6. **Bounded edit budget.** A round may propose a bounded number of edits
   (annealed over rounds). A critic proposes only edits that are expected to
   transfer; a pruner rejects edits that only fit the probe task. This follows
   RRSI (arXiv 2609.24972).
7. **Attribution.** Probe results are compared against an unchanged baseline on
   the same task and seed. Regressions are attributed to a specific module
   rather than to the loop as a whole; the modular fault-localization idea is
   from ModularRSI (arXiv 2609.14857). A paired evolving/non-evolving comparison
   guards against misattributed safety regressions, following SEABench
   (arXiv 2609.35596).
8. **No self-approval and no silent state.** The loop cannot set its own status,
   edit its own acceptance criteria, or write to the lesson library as
   `adopted`. Lesson status changes stay owner actions.

A future Loop C PR is acceptable only with:

- a benchmark adapter and a held-out task set, independent of the tasks used to
  propose the edit;
- a baseline run and a candidate run with the same model, seed, budget, and
  judge;
- the judge independent of the subject model, with a falsification battery
  (the existing L3 runner already enforces this);
- per-gate results with denominators, not a single aggregate score;
- a written rollback path and the flag name.

## What the current layers do

- `GET /api/tasks/{id}/outcome` (PR #102) records what a task produced and what
  it cost: findings by disposition and severity, retest verdicts, tokens, tool
  calls, skill misses, wall time.
- `M1NERVAC0NSOLE_RSI_LESSONS=off|shadow|inject` (PR #104, default `off`)
  extracts evidence-gated lessons from terminal tasks as `candidate` rows and,
  in `inject` mode, appends a code-owned data-not-instructions block.
  **Prompt-cache prefix invariance**: because `frameLessonsBlock` and memory
  data envelopes carry per-assembly random nonces (`agent/data_envelope.go`),
  they must be placed *after* `DynamicBoundary` (or in user input), never
  inside the static system prefix ahead of `DynamicBoundary`, so consecutive
  `Plan()` and `Worker.execute()` calls keep their provider KV cache hits.
  Selection is adopted-only (`TaskLessonsAdopted`); extraction never adopts.
  `PATCH /api/lessons/{id}` is the owner gate between `candidate`, `adopted`
  and `retired`, and usage is logged in both shadow and inject modes.
- `GET /api/skill-gaps` (PR #106) turns the existing miss ledger into a
  capability backlog.
- At task close `DraftKnowledgeFromFindings` turns confirmed findings into
  task-scope `indicator` candidates, and `knowledge_auto_promote_uses` (default
  0, off) promotes a candidate used across at least two tasks through the same
  hygiene pipeline. `POST /api/tasks/{id}/reflections/derive` re-derives a
  task's intent and task reflections idempotently.
- `llm_records` records wake-phase trajectory tuple columns (`intent_id`,
  `turn_index`, `parent_record_id`, `verifier_outcome`) alongside raw wire
  bodies (spilling oversized >256 KiB responses to content-addressed
  `<sha256>.raw` files referenced in `response_body.capture_spills`). Offline
  export (`deployment/export_traces.py --pairs`) and the headless evaluation gate
  (`deployment/verify_learning.py`) consume those traces; live promotion remains
  an explicit operator action.

None of these changes an agent's instructions on its own. Shadow mode exists to
measure whether retrieval helps before any harness edit is attempted.

## Memory: knowledge base and reflection pool (Loop B)

Two stores feed an agent's working memory. Neither edits a prompt body, a gate
or a skill; both stay inside Loop B (data an agent may read), never Loop C.

- **Knowledge base** (`knowledge_entries`). Searchable technique, tool, opsec,
  indicator, playbook, lead and note entries. Retrieval is Postgres full-text
  search over title, tags and body with the `english` configuration: the query
  is parsed by Postgres itself, so the query and the index agree on what a word
  is, its lexemes are ORed because ANDing a natural-language question against
  one entry returns nothing, and rank is normalised by length with lexemes that
  match most visible entries dropped, because `ts_rank_cd` has no IDF and a
  common word would otherwise outrank the rare term the caller meant. The
  operator's own list filter keeps AND and falls back to the ORed form, flagged
  `relaxed`, only when AND finds nothing.
  Scopes are `global`, `environment`, `company` and
  `task`; `environment` holds what is true of the platform the agents run on
  (proxy behaviour, network shape) rather than of a target, carries an
  `env:<name>` tag, and its adopted entries are loaded directly via
  `ListEnvironmentKnowledge` and injected at task start whatever
  the task is about. `lead` is a route that was reasoned out but never executed:
  `knowledge_add` takes a `proof_basis`, and a `playbook` that cannot cite
  `executed-live` or `executed-lab` is stored as a `lead`. An entry that two
  independent tasks judged `wrong` is flagged `disputed`; the flag is advisory
  and never retires it, so voting cannot silence memory. Shortcut: keyword
  recall only, no semantic search; upgrade to pgvector when an embedding
  provider is configured.
- **Reflection pool** (`task_reflections`). What one task learned, per
  kind: `opsec` (what a defender could see), `noise` (redundant or low-yield
  work), `lookfor` (leads not chased), `learning`, `mistake`. Two sources: the
  engine derives them from run data at the end of every intent and at task close
  (error rate excluding platform guard/intercept denials, duplicate requests,
  no-yield intents, guard denials, `recovery-pivot` learning when an error or
  repeated attempt pivots to a distinct working approach that yields facts or
  findings, finding quality, calls per finding, skill misses), and agents add
  their own with `reflect` before finishing an intent. `memoryReflections`
  groups duplicate summaries in SQL (`count(*) OVER (PARTITION BY summary)`) and
  preserves tooling/same-asset and agent-authored ordering.

Loop closure: one selector (`db.SelectMemory`) builds the block the planner
carries every round and each worker receives at launch, so a lesson written
mid-task reaches the next round instead of waiting for the next task. It holds
prior attempts by finished intents on the same assets, each shown by its
best-matching yielded fact; the task's reflections, tooling lessons and
same-asset rows first and agent-written rows ahead of engine heuristics; and an
index of the task's own candidates. The start-of-task block holds the adopted
environment entries in full, then a title index of the other adopted entries
the task can see, as many as the budget allows, so no body crowds another entry
out, and `recall(id="K17")` returns the full text under the same visibility rule as
search. One packer owns each budget: an entry that does not fit is skipped, not
a reason to stop, and the ids it wrote are the ids the usage ledger records.
Everything rendered is flattened to one line, length capped and framed as data
from earlier work, because it can contain target-controlled text.

Operational security rules, all enforced in code (`db/scrub.go`, `db/knowledge.go`, `db/reflection.go`):

1. Every write is scrubbed for credentials via `ScrubSecrets` (bearer tokens,
   key=value secrets, JWTs, cloud keys, private keys, URL userinfo, quoted or
   unquoted `Authorization`/`Proxy-Authorization` Digest/Negotiate/NTLM headers,
   `Cookie`/`Set-Cookie` pairs, long opaque blobs).
2. Agent-written entries are task-private candidates, generalised on write with
   the task's own identifiers replaced, so a lesson reads as a condition and a
   mechanism rather than as one box's address (the concrete values stay in the
   exploration graph). A candidate never leaves its task, so nothing crosses an
   engagement until the owner promotes it.
3. Promotion to company or global scope (and edits to non-task entries in
   `UpdateKnowledge`) is an owner action and re-scrubs the entry using the
   canonical `compileTargetIdentifiers` / `scrubWithIdentifiers` pipeline
   (longest-first, whole-token matchers backed by a bounded 4096-entry regex
   cache) with the origin task's scope identifiers (hosts, IPs, company names)
   replaced by `<target>`, `<ip>` and `<email>`. The response reports how many
   redactions were made. Promotion also runs `KnowledgeHygieneIssues`: an
   instruction-injection marker, a target identifier, an IP or an email refuses
   it, and the entry stays a candidate for the owner to fix.
4. An agent can never set `adopted`; status changes stay owner actions, as for
   lessons. Agent writes are also refused if they collide with an
   operator-owned or `retired` title.
5. Per-task caps (`MaxKnowledgePerTask = 100` machine-written knowledge entries,
   `MaxReflectionsPerTask = 300` reflections) and field length caps bound noise.
   Overflow is an error, not a silent drop.
6. A `wrong` verdict recorded by two independent tasks about the same entry sets
   its advisory `disputed` flag (`RefreshKnowledgeDispute`). The flag never
   retires or hides the entry, so no agent - or target text steering one - can
   silence memory by voting.

Flag: `M1NERVAC0NSOLE_MEMORY=off|inject` (default `inject`), read per task-bundle build.
Deleting a task deletes its task-scoped knowledge and reflections.

Curation (owner side). `/system/memory` browses both stores, edits and promotes
entries, graduates a reflection into a task-scoped candidate, and previews the
exact block a task or a given intent would be injected with
(`GET /api/memory/preview`, `intent_id` for a launch block). Its Review view
lists one task's candidates ordered by what their origin intent produced, with
the redaction count a promotion would make and the nearest adopted entry, and a
finished task with candidates shows "N to review" on the tasks list and detail
page so the owner is told without opening the page. The Knowledge browser can
filter `disputed` entries and adopted entries with no `knowledge_usage` row, so
a never-used entry is visible rather than assumed useful. Lessons are reviewed
the same way: extraction writes `candidate`, only adopted rows reach a prompt,
and `PATCH /api/lessons/{id}` changes one.
`POST /api/tasks/{id}/reflections/derive` re-derives a task's intent and task
reflections.

`knowledge_usage` records which entries were read back - start-of-task block,
per-round block, or an agent's `recall`, including a body pulled by id - so a
dead entry is distinguishable from a load-bearing one; it is best-effort
telemetry and never fails a prompt build. Measured 2026-11-14: of 20 `recall`
calls in the recorded tasks, 11 passed an id (a body pulled after a title in the
block) and 9 ran a query, so the title-then-body path is real and not
theoretical. An agent can judge an earlier item
with `reflect(about=[...], verdict=confirmed|wrong|stale)`; the verdict renders
next to its target and never hides it, so no agent can silence a warning. The
`curator` assistant shares the chat stack and is propose-only: its
five tools (`memory_search`, `memory_read`, `memory_propose`,
`reflection_search`, `task_digest`) are bound to that agent alone, and its
writes are task-scoped candidates, generalised like any other agent write.
Promotion stays the owner's unless the operator opts into
`knowledge_auto_promote_uses`, which promotes only a candidate already used
across the configured number of tasks (never a fresh one) and still runs the
hygiene pipeline.

## Credits

The admission rule (no lesson without cue, action, and evidence) and the
propose/probe/compose shape come from:

> Harness^2: Recursive Agent Harnessing for an Open World.
> Ruiyao Xu, Yanfei Chen, Zhongying CuiZhu, Bhavana Dalvi Mishra, Yifei Ming,
> Han Yu, Rujun Han, Chen-Yu Lee, Tomas Pfister. arXiv:2610.14224, 2026.
> Google Research. Apache-2.0. https://github.com/google-research/harness2

The evidence taxonomy used in the design (task gain, retained gain, improver
gain) and the implementation pointers come from:

> awesome-rsi, lobehub. https://github.com/lobehub/awesome-rsi

Specific ideas referenced above:

- RRSI: Regularized Recursive Self-Improvement of Agent Harnesses,
  arXiv:2609.24972 (annealed edit budget, critic and pruner).
- ModularRSI: Modular and Generalizable Recursive Harness Self-Improvement,
  arXiv:2609.14857 (module-level fault localization from success/failure
  contrast).
- SEABench: Benchmarking Endogenous Misalignment in Self-Evolving Agents,
  arXiv:2609.35596 (paired evolving/non-evolving attribution).
- Agentic Harness Engineering: Observability-Driven Automatic Evolution of
  Coding-Agent Harnesses, arXiv:2604.25850 (observable edits with predictions
  verified later, the same discipline as the benchmark gate here).
- A Safety in Self-Evolving Agents survey, arXiv:2610.00093 (why properties
  must survive accumulation and cross-context reuse, not just entry screening).

Only ideas are borrowed. This console is independent Go and Python; no source
from harness2 or the referenced projects is copied.
