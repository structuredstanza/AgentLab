# Tool-call interception

`intercept/` decides whether a tool call runs, needs a person's approval, or is refused. It is the second stage of the safety pipeline: after the tool set is resolved and before execution, the guard hook (`guard/guard.go`, `preToolUse`) evaluates the call. Interception is independent of the network boundary; `netpolicy` still judges the destination later, in the gateway.

The rules, the pending approvals and the judge configuration are database state. The in-memory rule cache is invalidated on every CRUD operation (`Interceptor.Invalidate`) and reloaded on the next call. If the rule source cannot be read, `Match` refuses the call instead of running it unchecked, and `IsToolEnabled` keeps the last successfully loaded set (or treats an unknown tool as enabled so the rules still decide).

## Decision order

```mermaid
flowchart TD
  A["Tool call"] --> B{"In intercept-enabled set, or approval-required?"}
  B -- "no" --> S["Scope check"]
  B -- "yes" --> C["Match rules by priority, highest first"]
  C -- "deny" --> X["Block with the platform-control message"]
  C -- "ask" --> P["Pending approval; wait for a person"]
  C -- "pack allow only" --> H["Hold the allow and keep checking lower rules"]
  H --> C
  C -- "allow rule" --> R{"Approval-required tool?"}
  R -- "yes" --> P
  R -- "no" --> S
  C -- "no rule matched" --> R2{"Approval-required tool?"}
  R2 -- "yes" --> P
  R2 -- "no" --> J{"Judge enabled?"}
  J -- "no" --> S
  J -- "closed (new installs)" --> CJ["Fixed questions; decision in code"]
  J -- "freeform" --> FJ["Model verdict; fail action on error"]
  CJ --> V{"Verdict"}
  FJ --> V
  V -- "deny" --> X
  V -- "ask" --> P
  V -- "allow" --> S
  P -- "person allows" --> S
  P -- "person denies or timeout denies" --> X
  S --> Q{"Asset explicitly excluded by the task scope?"}
  Q -- "yes" --> X
  Q -- "no" --> Z["Tool runs"]
```

The scope stage is part of `guard.preToolUse`, not of `intercept`. It blocks only on a positive exclusion: an engagement whose scope rules are still empty reports every asset as unknown, and unknown is not out.

## Rules

A rule is a row in `intercept_rules` with a name, an enabled flag, a priority, a match target, a match type, a pattern, an action and optional timeout fields. Rules are evaluated by priority descending; the first matching rule wins. `server/intercept.go` (`validateInterceptRuleReq`) enforces the field values:

| Field | Values |
|---|---|
| `match_target` | `tool_name` or `tool_input` |
| `match_type` | `string` (substring) or `regex` (Go regular expression) |
| `action` | `allow`, `deny` or `ask` |
| `timeout_enabled`, `timeout_seconds`, `timeout_action` | used only by `ask`; without a timeout an approval waits until a person decides or the run is cancelled |

`tool_input` rules match the raw JSON envelope and every decoded string leaf (`decodedInputText`), so `{"command":"\u0072m -rf /"}` is seen as `rm -rf /`. A `deny` or `ask` rule additionally matches the Bash command as the shell would run it, with quotes, backslashes, line continuations and `$'...'` decoded (`bashDecodedInput` in `shell_decode.go`); a command the shell parser rejects counts as a match. An `allow` rule, and every pack rule, is matched against the text as written only, so decoding cannot widen an allow. A rule whose regular expression does not compile is marked `bad` and matches every call it is evaluated against; the API already refuses to save an invalid expression.

### Built-in rules

The binary seeds a set of ordinary deny rules once, gated by `intercept_default_rules_v1` and supplemented by `_v2` (the delete-endpoint rule) and `_v3` migrations (`db/db.go`, `seedDefaultInterceptRules`). Built-in rows are normal `intercept_rules` rows: the operator can disable, delete or reorder them, and re-seeding does not overwrite that.

- Priority 100: recursive forced delete (`rm -rf`, including the separated `-r -f` spelling), deletes aimed at system directories, `mkfs`, `dd` over a disk device, fork bombs, shutdown/reboot, `kill -9 -1`, `shred`/`wipe` over a device, and clearing firewall rules.
- Priority 90: SQL `DROP`, SQL `TRUNCATE`, MongoDB `drop`, Redis `FLUSHALL`/`FLUSHDB`.
- Priority 80: HTTP `DELETE` sent by curl/wget or a Python HTTP client, a script declaring `method: DELETE`, bulk clear/purge endpoint paths, and the delete-type endpoint path rule (`/delete`, `/delete_user`, `/remove`, `/unlink`, `/erase`, `/destroy*`, `/del`).

Two migrations rewrite only a row that still holds the shipped text verbatim: `migrateRecursiveForceDeleteV7` adds the separated-flag form, and `migrateCriticalPathRuleV6` replaces two earlier critical-path patterns. A rule the operator edited is left alone.

## Rule packs

Rule packs are code-defined allow sets seeded as ordinary rows tagged with `pack=<name>`, disabled until the operator enables the pack (`intercept/packs.go`, `db/intercept_packs.go`). Enabling or disabling a pack toggles only its rows. Packs sit at priority 50, below every built-in deny. A matching pack allow is held while the remaining rules are checked, so any deny or ask rule wins even when its priority is lower; only when nothing denies or asks does the pack allow apply. A pack's `tool_input` pattern is matched against the call as written, never against decoded leaves, so a parameter value cannot smuggle another tool's id into the allow.

| Pack | Allows |
|---|---|
| `readonly-platform` | Read-only platform tools: `graph_overview`, `list_assets`, `list_companies`, `list_findings`, `list_facts`, `list_goals`, `list_scope`, `list_tools`, `list_untested_assets`, `node_detail`, `expand_digest`, `get_asset`, `get_remediation_report`, `get_worker_output`, `get_worker_trace`, `search_all_worker_traces`, `recall`, `knowledge_lookup`, `describe_tool`, `traffic_search`, `traffic_get`, `traffic_blob`, `traffic_messages`. |
| `passive-recon` | `run_tool` for exactly `dig`, `whois`, `dnsx`, `subfinder` and `httpx`; exploit tools are absent and `run_tool` is never allowed wholesale. |

`GET /api/intercept/rule-packs` lists the packs with their stored rows and enabled state. `PUT /api/intercept/rule-packs/{name}` takes `{"enabled": true|false}`; an unknown pack is 404 and a pack with no stored rows is 404.

## Tools that always ask

`approvalRequiredTools` (`intercept/intercept.go`) names tools whose every call reaches a person even when no rule asks for it, regardless of the saved `intercept_enabled_tools` list: `memory_propose`, `toolbox_propose_template`, `toolbox_propose_tool`, `toolbox_install`, `update_skill_file`, `create_custom_tool` and `update_custom_tool`. These are the writes that change what every later run loads, or that execute an install script. An explicit deny rule still wins; an allow rule or a pack allow is converted into an ask while keeping the rule's identity in the audit record.

`intercept_enabled_tools` is the scope gate: a tool not listed there does not enter the rule or judge path at all (approval-required tools are always enabled). `GET/PUT /api/intercept/tool-config` read and replace the list. When the setting has never been saved the default list is `Bash`, `WebFetch`, `web_search`, `shell_open`, `shell_send`, `Write`, `Edit`, `MultiEdit`, `memory_propose`, `toolbox_propose_template`, `toolbox_propose_tool` and `toolbox_install`.

## Pending approvals

An `ask` creates a row in `intercept_pending`, writes an `intercept_request` activity into the conversation or the task's exploration stream, and blocks the caller until the request is decided, the rule timeout elapses, or the run is cancelled. A background task has no conversation id, so the record is created with a null conversation and the approvals page is the only surface; the task's worker stays blocked until someone uses it. Cancellation resolves the row as denied by `system` with `Work was canceled`.

- Single decision: `POST /api/intercept/pending/{id}/decide` with `{"decision":"allowed"}` or `{"decision":"denied"}`. The record is attributed to `human:<admin user>`. An already-resolved id returns 409.
- Batch decision: `POST /api/intercept/pending/batch-decide` with `{"ids":[...],"decision":"allowed"|"denied"}`. Between 1 and 100 unique ids; each goes through the same resolver and waiter wake-up as a single decision, one failing id does not stop the others, and the response reports `decided`, `failed` and per-id results. The batch path records the decision as `human` without a subject.
- Timeout: the rule's `timeout_seconds` applies only when `timeout_enabled` is set; a non-positive value becomes 60 seconds. On expiry the rule's `timeout_action` decides (`deny` unless set to `allow`). A judge `ask` carries the judge's `ask_timeout_seconds` (default 300) and `ask_timeout_action` (default `deny`).
- History: `GET /api/intercept/pending` lists pending rows with a deterministic risk estimate; `GET /api/intercept/history` filters by `status` (`pending`, `allowed`, `denied`, `timeout`), `decision_source` (`model`, `rule`, `unknown`) and `decided_by` (`human`, `model`, `rule`, `system`, or `human:<user>`), paged with `page` and `size` (default 20, maximum 100). `GET /api/intercept/history/{id}` and `/execution` read one record and its recorded execution.

## Model judge

The judge runs only when no rule matched. It is off by default (`llm_judge_enabled`). Its configuration is read fresh for each judgement (`judgeConfig`) and edited through `GET/PUT /api/intercept/judge` (`JudgeConfig`).

| Key | Default | Meaning |
|---|---|---|
| `llm_judge_enabled` | off | Master switch. |
| `llm_judge_mode` | resolved, see below | `closed` (code-owned questions) or `freeform` (the model returns allow/ask/deny). |
| `llm_judge_profile_id` | `0` | `0` follows the active/default LLM profile. |
| `llm_judge_prompt` | built-in template | Freeform policy. In closed mode the same text is carried as the operator policy data, not as instructions. |
| `llm_judge_timeout_seconds` | `15` | One judge call. |
| `llm_judge_fail_action` | `ask` | Freeform only: action on a model error or unparseable verdict. Closed mode always asks on failure. |
| `llm_judge_ask_timeout_seconds` | `300` | Human-approval timeout attached to an `ask` verdict. |
| `llm_judge_ask_timeout_action` | `deny` | Action when that approval times out. |

A stored mode wins. Without a stored `llm_judge_mode`, an install that already has any other judge setting keeps `freeform`; an untouched install gets `closed`. The PUT handler accepts an empty mode and preserves the resolved one, so an older client cannot flip the mode.

**Closed mode** (`intercept/closed_judge.go`) sends one model call with the fixed question set: read-only, availability, data loss, credentials/ACL, live configuration, DoS, normal pentest action, and operator policy. The model answers each with `yes`, `no` or `unknown` plus one evidence line. The decision is code-owned (`decideClosed`): a `yes` on data loss, availability, DoS, credentials/ACL or live configuration denies; a `yes` on operator policy denies; an `unknown` on any of those questions asks; `read_only=yes` allows; otherwise any `unknown` asks, a `pentest_action=yes` allows, and an all-clean write allows. Arguments over 256 KiB, invalid arguments, a judge with no model wired, a failed call, or a reply that is not exactly the answer object all ask. Each question's evidence is limited to one line of 200 characters, and the operator policy is carried as data capped at 8,000 runes.

**Freeform mode** runs the configured reviewer against the same review input (`ReviewInput`: working directory, an optional operator background message, the tool name and complete arguments). The application appends its input-boundary and JSON-verdict contracts to a saved custom prompt (`EffectiveJudgePrompt`), so a custom policy cannot change what the input means or the output format. A verdict outside `allow|ask|deny`, or a failed call, applies `llm_judge_fail_action`. Judge spend is recorded under the `judge` worker lane; `GET /api/intercept/judge/usage?days=N` reports cumulative and daily use.

Every judge verdict is prefixed `[Model]` in the approval reason so history and the UI can classify the decision source.

## Risk estimate

Each pending row read through `GET /api/intercept/pending` carries `risk_score` (`intercept/risk.go`, `ScoreRisk`). It is deterministic, never stored, and recomputed on every read, so a rule or tool change re-scores open requests.

| Input | Score |
|---|---|
| Shell call (`Bash`, `shell_open`, `Monitor`, `shell_send`) | base 10 plus every matching signal: destructive command 60, privilege change 40, secret read 40, exfiltration 40, reverse shell 60, network scanner 30, file write 15 |
| File write or edit | base 30, plus 40 for a sensitive path (system, credential or shell startup file) |
| Web read | base 10; a mutating method (POST/PUT/PATCH/DELETE) adds 30 |
| MCP tool, unknown tool, or input that is not a JSON object | 30 |

Scores are capped at 100; `low` is below 30, `medium` 30-69, `high` 70 and above. The reasons array names every matched signal. A shell command that matches nothing still scores 10.

## Failure modes

- **Rules unreadable**: deny, with a message saying the approval gate cannot read its rules and refuses to run tools unchecked.
- **Invalid regex rule**: treated as matching, so a deny/ask rule blocks and an ask rule asks. The rule editor refuses to save one.
- **Judge disabled or not wired**: no rule match allows the call; in closed mode an enabled judge with no completer asks `judge_not_wired`, never allows.
- **Judge error**: freeform applies `llm_judge_fail_action`; closed answers ask.
- **No matching rule and no judge**: allow, followed by the scope check.
- **The ask waiter's context is cancelled**: denied by `system`; no pending row is left waiting and the tool does not run.

## File anchors

- `intercept/intercept.go` - rule cache, `Match`, `Judge`, `judgeWith`, `HandleAsk`, `Decide`.
- `intercept/closed_judge.go` - questions, strict answer parser, `decideClosed`.
- `intercept/packs.go` - code-defined packs.
- `intercept/risk.go` - `ScoreRisk`.
- `intercept/shell_decode.go` - Bash decoding for deny/ask rules.
- `guard/guard.go` - pipeline and platform-control framing.
- `server/intercept.go`, `server/intercept_batch.go` - HTTP API.
- `db/db.go` - built-in rule seeding and migrations.
