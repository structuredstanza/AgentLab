package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/norma/permission"
	actool "github.com/structuredstanza/norma/tool"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// This file implements P2, the "cross-task orchestration toolset" (docs/\u8dd1\u5206\u7f16\u6392 §2 P2). These are host tools—they need
// access to the Manager (the Store of any task), the Engine (for pausing), and the task-creation flow, so they live in the server layer.
// Read-type tools redirect the existing per-task tools to run against the target task's store (by building a temporary ToolSet
// and calling the corresponding tool), thereby reusing exactly the same logic; control-type tools (spawn/pause) call the Manager/Engine directly.
// They are seeded into the tools table like traffic tools and bound per agent (only visible when bound to the orchestration agent).

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...)    // Platform operation tools (create/edit skills/tools/MCP, for Auto use)
	tools = append(tools, s.curatorTools()...)     // Memory-curation tools, bound to the curator chat agent only
	tools = append(tools, s.toolCuratorTools()...) // Toolbox-curation tools, bound to the toolcurator chat agent only
	// The drafter's list_tools is the platform tool appended above; a second
	// copy would reach the model as two functions with one name.
	seen := make(map[string]bool, len(tools))
	for _, t := range tools {
		seen[t.Name()] = true
	}
	for _, t := range s.drafterTools() {
		if seen[t.Name()] {
			continue
		}
		tools = append(tools, t)
		seen[t.Name()] = true
	}
	// The native Chromium driver is the testing browser, and the only one: the
	// Playwright MCP is retired. The scope guard wraps these as it wraps every
	// browser tool.
	for _, t := range s.browserTools() {
		if seen[t.Name()] {
			continue
		}
		tools = append(tools, scopeGuardTool(s.m.Assets(), t))
		seen[t.Name()] = true
	}
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] failed to load: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
	// name into a deferred entry only for agents it's actually bound to (so we don't
	// advertise a tool the per-agent binding will drop from the callable set).
	deferred := map[string][]string{}
	rows, _ := s.m.pg.ListCustomTools()
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolAskOperator(),
		s.toolReportBlocked(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
	}
}

// --- schema helpers ---

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// parseProfileID reads an LLM profile id from a tool arg that may arrive as a JSON
// number (5) or a numeric string ("5"); returns 0 when absent/unparseable.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// delegateToTask resolves the `task_id` in the input, builds a ToolSet bound to
// that task's store, strips task_id, and calls the chosen per-task tool — so the
// cross-task read reuses the exact in-task logic against another task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id is required"), nil
	}
	t, ok := s.m.Task(head.TaskID)
	if !ok {
		return actool.Errorf("task not found: " + head.TaskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)         // Generic wake-up (write operations without a dedicated callback go through this; read tools are no-op)
	tsx.SetNotifyHint(t.NotifyHint) // add_hint → records a "human added N strategic hints: …" entry, triggering and waking the planner
	return pick(tsx).Call(ctx, inner, nil)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"List all tasks (id/description/goal/status/runtime/parent task/LLM config). The orchestration agent uses this to see the global picture, spot tasks that have been stuck too long, and see which LLM each task uses. Runtime: running = created→now; terminal = created→last activity (seconds). llm_profile: the config name used by the task's planner/worker; (active profile) = follows the global active profile.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.resolvedTaskStatus(t)
				end := lastAct[t.ExpID]
				if live := s.engine.LastActivity(t.ID); live > end {
					end = live
				}
				dur := int64(0)
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(active profile)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(deleted)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// orchestration agent can pick one for spawn_task's llm_profile. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"List available LLM profiles: id, name, model, format, and whether each is the currently active profile. Pass an id as spawn_task's llm_profile_id to give a subtask its own LLM (for example, a cheap model for recon and a strong model for exploitation). API keys are not included.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"Create a subtask and start its exploration engine; returns task_id. Use it to hand off one piece of work (for example, one challenge or one goal) as an independent task. parent_ref is optional: set it to the parent task id linked to the current orchestration to create a parent-child link.",
		objSchema(map[string]any{
			"description":            strParam("Task description (short title)"),
			"goal":                   strParam("Task goal (what to achieve)"),
			"parent_ref":             strParam("Optional: parent task id (for a parent-child link)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("Optional: source task ids to inherit read-only (up to %d). The subtask can read the assets and conclusions these tasks have already established as a starting point. Unlike parent_ref's pure parent-child pointer, this inherits content.", db.MaxTaskSourceCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "Optional: LLM profile id for this subtask's planner/worker (see list_llm_profiles). If empty, inherit from the parent task, then fall back to the global active profile"},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "Optional: task-level timeout (seconds). When reached, a graceful wrap-up runs and the task enters the timeout terminal state. Empty or 0 = no limit"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "Optional: planner heartbeat interval (seconds). If this much time has passed since the last planning round ended or the task started with no trigger in between, a planning round is triggered (a deadlock fallback that also wakes the planner to supervise in-flight workers). Empty or 0 = default 600 (10 min)."},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "Optional: for simple tasks. When enabled, a seed intent (content = description + goal) is issued at creation so the worker starts right away without waiting for the first planner round, useful for testing; default false (standard plan-first flow)."},
		}, "description", "goal"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "Untitled task"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal is required"), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			// Read-only inherited source tasks: count upper limit + each id must be valid, deduplicated, and existing; validation rules are consistent with HTTP task creation.
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("up to %d source tasks can be selected", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("invalid or duplicate source task id"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("source task #%d not found", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			// LLM profile resolution: explicit id > inherit parent's pin > active(nil).
			var pin *int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM profile #%d not found or has no API key set", id)), nil
				}
				pin = &id
			} else if a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok {
					pin = pt.LLMProfileID
				}
			}
			var llmIDs []int64
			if pin != nil {
				llmIDs = []int64{*pin}
			}
			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				SourceTaskIDs:        sourceIDs,
				LLMProfileIDs:        llmIDs,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.ParentRef != "" {
				t.ParentRef = a.ParentRef
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					_ = s.m.PG().SetParentRef(id, a.ParentRef)
				}
			}
			// Shared post-creation flow, reusing the same launchTask as HTTP task creation (server.go createTask):
			// seed + make goal decomposition visible in the background (round 0 / LLM step / per-goal) + engine.Run.
			// seed_first_intent defaults to false (standard flow: plan first, then execute); for simple tasks it can be enabled to dispatch a single work directly as a test.
			s.launchTask(t, a.Description+" "+a.Goal, a.SeedFirstIntent, false)
			return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "Pause the specified task (stops its planner/worker loop).",
		objSchema(map[string]any{"task_id": strParam("ID of the task to pause")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task not found: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "Read the exploration graph overview for the specified task (same as graph_overview: asset counts, frontier, findings, coverage, etc.). Specify the task with task_id.",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "Read the confirmed findings of the specified task (including flag/PoC; each has id/task_id/intent_id/vulnclass/severity/summary/status). Specify the task with task_id.",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "Inject a strategic hint into the specified task (its planner reads it when generating the next round of intents).\n"+
		"★ Prefer batching: put multiple hints in the hints array and submit them in one call (returns an ids array with the same length and order as hints; failed items have id=0). For a single hint, omit hints and pass text at the top level.\n"+
		"supersedes: ids of earlier hints of that task which this hint replaces; they are marked consumed and stop reaching the planner.",
		objSchema(map[string]any{
			"task_id":      strParam("task id"),
			"hints":        map[string]any{"type": "array", "description": "[Use this first] Hint array; each element has the same fields as the top level (text/asset_ids/traffic_refs/supersedes).", "items": objSchema(map[string]any{"text": strParam("Hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema(), "supersedes": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Ids of earlier hints of that task that this hint replaces (they become consumed)"}})},
			"text":         strParam("[single] hint content"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Anchored asset ids (optional; 0, 1, or more; asset ids within this task)"},
			"supersedes":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "[single] Ids of earlier hints of that task that this hint replaces (they become consumed)"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"View the execution of one work (intent) in the specified task: get_task_worker_trace(task_id, intent_id) shows step summaries; add step_ids=[...] to fetch the full content of those steps (at most 5 per call; if more are given, only the first 5 are returned).",
		objSchema(map[string]any{
			"task_id":   strParam("task id"),
			"intent_id": map[string]any{"type": "integer", "description": "intent id (a work in this task)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "Optional: step ids to fetch in full (at most 5 per call; only the first 5 are returned, the rest are listed in omitted_step_ids)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "List the works (intents) that ran in the specified task, with the step count for each, to find which works are worth reviewing (then use get_task_worker_trace).",
		objSchema(map[string]any{"task_id": strParam("task id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "Search the execution of all works in the specified task by keyword (returns matching step summaries + intent_id).",
		objSchema(map[string]any{"task_id": strParam("task id"), "q": strParam("search keyword")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"Read the full content of an exploration-graph node in the specified task (finding/fact/intent/goal: summary + details/evidence/PoC). id is the exploration node id (for example, from report_finding's return value or list_task_findings). Use this before writing a vulnerability report to fetch that finding's full evidence.",
		objSchema(map[string]any{
			"task_id": strParam("task id"),
			"id":      map[string]any{"type": "integer", "description": "exploration-graph node id (not an asset id)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// finding_id is the id report_finding returned ("finding recorded: <id>", the
// finding node id). The write (SetFindingReportByNodeID) is keyed by node_id and
// task-agnostic, so this host tool needs no task_id / exploration store.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"Write or update the [detailed report] for a recorded vulnerability (full Markdown text; replaces the previous content entirely). Pass the id returned by report_finding as finding_id (the number in \"finding recorded: <id>\"). The report should include: vulnerability overview, impact and harm, reproduction steps, evidence/PoC, remediation advice.",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "target finding id (the id returned by report_finding)"},
			"report":           strParam("full detailed report, Markdown format"),
			"evidence_version": map[string]any{"type": "integer", "description": "evidence version returned by get_finding_traffic; prevents the report from overwriting newer evidence changes"},
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
			}
			_ = json.Unmarshal(in, &a)
			nodeID := parseProfileID(a.FindingID) // Reuse the "number or numeric string" parsing
			if nodeID <= 0 {
				return actool.Errorf("invalid finding_id"), nil
			}
			// The write is keyed by node id, so without this check a run could
			// overwrite a finding that belongs to an unrelated task.
			// A run inside a task is scoped to it; a host-side call without task
			// context (reporter fixture, legacy callers) keeps the old semantics.
			if ri := agent.RunInfoFrom(ctx); ri.TaskID != 0 {
				task := s.m.ResolveTask(strconv.FormatInt(ri.TaskID, 10))
				if task == nil {
					return actool.Errorf("Error: task not found"), nil
				}
				var findingTaskID int64
				switch err := s.m.pg.QueryRow(`SELECT COALESCE(task_id,0) FROM findings WHERE node_id=$1`, nodeID).Scan(&findingTaskID); err {
				case nil:
					// task_id 0 (NULL) is an ownerless legacy finding: no other
					// task owns it, so the old task-agnostic behaviour stands.
					if findingTaskID != 0 {
						if _, _, allowed := findingProvenanceInTask(task, &findingTaskID); !allowed {
							return actool.Errorf("Error: this task cannot update this finding"), nil
						}
					}
				case sql.ErrNoRows:
				default:
					return actool.Errorf(err.Error()), nil
				}
			}
			// The S1 declaration is advertised on this tool too; only a call that
			// carries it replaces the stored one, so a plain report edit keeps it.
			// Validate it before writing anything, so a bad poe_level changes nothing.
			var present map[string]json.RawMessage
			_ = json.Unmarshal(in, &present)
			_, hasQuotes := present["evidence_quotes"]
			_, hasPoE := present["poe_level"]
			var quotes []string
			var poe int
			if hasQuotes || hasPoE {
				var perr error
				if quotes, poe, perr = agent.ParseFindingProofArgs(in); perr != nil {
					return actool.Errorf(perr.Error()), nil
				}
			}
			n, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return actool.Errorf(fmt.Sprintf("finding_id=%d not found (register it with report_finding first)", nodeID)), nil
			}
			if hasQuotes || hasPoE {
				var findingID int64
				if err := s.m.pg.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&findingID); err != nil {
					return actool.Errorf(fmt.Sprintf("finding %d report updated, but its proof could not be stored: %v", nodeID, err)), nil
				}
				if err := s.m.pg.SetFindingProof(ctx, findingID, quotes, poe); err != nil {
					return actool.Errorf(fmt.Sprintf("finding %d report updated, but its proof could not be stored: %v", nodeID, err)), nil
				}
				s.verifyFinding(ctx, findingID)
			}
			return actool.Text(fmt.Sprintf("finding %d report updated (%d chars)", nodeID, len(a.Report))), nil
		})
}

// orchestrationToolSeeds seeds the cross-task tools into the tools table so they
// are bindable per-agent (default: bound to nobody — opt-in for orchestration
// agents). First-insert only, like the traffic seeds. Returns the orchestration and
// platform tools so the caller can run the legacy text migration over them.
func (s *Server) seedOrchestrationTools() []actool.CoreTool {
	// task-op + platform tools default-bind to the built-in Auto agent (which is designed for
	// operation platform). SeedTool takes effect on first insert; rows already seeded in the old library are backfilled via seedAutoDefaultBindings.
	autoAgents, _ := json.Marshal([]string{"auto"})
	orchTools := s.orchestrationTools()
	platTools := s.platformTools()
	for _, t := range orchTools {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		if t.Name() == "bind_finding_traffic" {
			bindings = json.RawMessage(`["reporter"]`)
		}
		if t.Name() == "ask_operator" {
			bindings = json.RawMessage(`["worker","pentest"]`)
		}
		// The planner is the one that decides the engagement cannot continue, so
		// report_blocked is a planner tool: no other agent can park a whole task.
		if t.Name() == "report_blocked" {
			bindings = json.RawMessage(`["planner"]`)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	for _, t := range platTools {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		if b := manifestToolAgents(t.Name()); b != nil {
			bindings = b
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	s.seedManifestToolBindings()
	s.seedAutoDefaultBindings()
	s.seedPlannerDefaultBindings()
	s.seedMainAgentKillWorkBinding()
	s.seedPlannerListAssetsBinding()
	s.seedCompanyScopeRebind()
	s.seedWorkerReadToolsUnbind() // list_facts/list_companies/list_worker_traces are unbound from worker by default (one-time)
	s.seedWorkerReadbackRebind()  // Fix for an old migration that deleted bindings by mistake: re-bind search_all_worker_traces/get_worker_trace/node_detail back to worker (one-time)
	s.seedMemoryToolBindings()    // Knowledge/reflection tools: give them their default agent bindings on databases seeded before them (one-time)
	s.seedCuratorTools()          // Memory-curation tools: seeded bound to "curator" only, so no other agent can reach them
	s.seedToolCuratorTools()      // Toolbox-curation tools: seeded bound to "toolcurator" only, so no other agent can reach them
	s.seedDrafterTools()          // Plan-drafting tools: bound to "drafter" (list_tools is shared with worker/planner), so no other agent can draft a plan
	// The native Chromium driver is the only testing browser, so its tools are
	// always seeded and the idle reaper always runs: a session nobody touches
	// any more must not hold a Chromium process for the life of the server.
	s.seedBrowserTools()
	// The research browser is launched through the gateway, which only accepts a
	// session credential the backend mints per run. Assembly reads this hook;
	// nil means no gateway runs and the child gets no proxy argument.
	researchProxyFor = s.researchProxy
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-t.C:
				s.reapBrowsers()
			}
		}
	}()
	s.seedAutoReportFindingBinding()
	s.unbindGoalMetDefault()
	s.reseedGoalsPrompt()     // Added a "extract operation constraints" step to the goals prompt → existing databases get a new default version appended (one-time)
	s.reseedMainAgentPrompt() // Added "after the goal is achieved, ask via add_intent whether to create a goal" to the mainagent prompt (one-time)
	s.reseedPlannerPrompt()   // planner prompt: rewrite the justification for "0 intents" and add a quantified acceptance check (one-time)
	s.reseedWorkerPrompt()    // worker prompt: add an evidence threshold for negative conclusions (one-time)
	s.seedReporterAgent()     // Preset the "report writing" agent + tool bindings + finding trigger (one-time)
	s.relabelReporterAgent()
	s.upgradeReporterTriggerMessage() // Backfill migration for legacy databases: make reporter return evidence_version (one-time)
	s.seedFindingTrafficTools()       // Add optional evidence parameters and read-only evidence tools, preserving user configuration
	s.seedFindingWorkflowTools()
	// Note: pentest's default tool bindings need no migration — BuiltinToolSeeds already seeds
	// list_assets/insert_assets/report_finding/list_findings/list_companies together with
	// Seed pentest together with the others (the project has no existing database yet, so no migration).
	return append(orchTools, platTools...)
}

// refreshBuiltinToolSchemas propagates code schema/description changes on the
// orchestration + platform tools into already-seeded rows ONCE per version flag —
// SeedTool is first-insert-only, so a new param (e.g. spawn_task's llm_profile) never
// reaches an old DB otherwise. Preserves each tool's agent binding + enabled flag.
// Bump the flag whenever these tools' schemas/descriptions change in code.

// manifestToolAgents returns the default agent binding for a platform tool, or
// nil to fall back to the platform default (Auto only).
//
// run_tool and list_tools are how an agent uses a declared tool instead of
// hand-building a Bash command line. Binding them only to "auto" left every
// worker with Bash as its sole execution path, while run_tool's own description
// and the recon-orchestration skill told the model to prefer run_tool over Bash
// — an instruction it had no way to follow. The planner gets them so an intent
// can name a manifest id; the worker gets them because the worker is what
// actually runs the scan.
func manifestToolAgents(name string) json.RawMessage {
	switch name {
	case "run_tool", "list_tools":
		return json.RawMessage(`["auto","worker","planner"]`)
	}
	return nil
}

// seedManifestToolBindings backfills the run_tool / list_tools bindings onto
// worker and planner ONCE (guarded by a settings flag).
//
// SeedTool is first-insert-only, so changing the seed above fixes new databases
// and leaves every existing one with the old "auto"-only binding — the exact
// state in which a worker is told to prefer run_tool and cannot call it. Fresh
// DBs already have the new binding and this is a no-op there. One-shot so an
// operator who deliberately unbinds them later is not overridden.
func (s *Server) seedManifestToolBindings() {
	const flag = "manifest_tool_bindings_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := []string{"run_tool", "list_tools"}
	for _, agentKey := range []string{"worker", "planner"} {
		if err := s.m.pg.AddAgentToToolBinding(agentKey, keys); err != nil {
			log.Printf("[tools] failed to backfill %s bindings onto %s: %v", keys, agentKey, err)
			return // leave the flag unset so it retries next startup
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] bound run_tool/list_tools to worker and planner (one-time; workers previously had Bash only)")
}

// unbindGoalMetDefault removes goal_met's default "planner" binding ONCE (guarded by
// a settings flag), so existing DBs match the new default of NO agent. goal_met bypasses
// per-goal prove_goal to declare the whole task done — powerful/risky and redundant with
// the prove_goal→auto-complete path — so it ships unbound; users can re-bind it per agent
// in the UI. A user's own binding to another agent is untouched (we only strip planner).
func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] goal_met failed to unbind from planner: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedGoalsPrompt refreshes the goals decomposer prompt to the current code default, because the default text now adds a step:
// "extract operation constraints (set_constraints) first, then decompose goals". SeedPromptIfEmpty only inserts on first seed, so old libraries
// The existing version 1 won't receive this step. Here we use version management to [append a new version] and switch to it (ResetPromptToDefault),
// The old version is still kept in history, so if the user has customized it, it can be recovered from the version record. Guarded by a settings flag → runs only once;
// From now on, bump this flag whenever the default changes again. Fresh libraries need no handling (SeedPromptIfEmpty already seeds the latest default).
func (s *Server) reseedGoalsPrompt() {
	const flag = "goals_prompt_constraint_step_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // Attempt only once, regardless of success or failure
	a, err := s.m.pg.GetAgentByKey("goals")
	if err != nil || a == nil {
		return // When a fresh library has no agent row yet, seedPrompts will directly seed the latest default, so this migration is not needed
	}
	tmpl := agent.BuiltinPromptSeeds()["goals"]
	if tmpl == "" {
		return
	}
	// For a brand-new library, seedPrompts has already seeded the latest defaults → the current version already equals the code default, so there is no need to append a duplicate version.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] goals prompt reset to new default failed: %v", err)
		return
	}
	log.Printf("[prompts] goals prompt appended new default version (adds the sampling-constraint step; one-time)")
}

// reseedMainAgentPrompt refreshes the mainagent prompt to the [current code default] — the default text adds a guidance passage: "After all goals are achieved, when add_intent directly submits an intent, ask the person whether to register it as a formal goal",
// after add_intent directly files an intent upon achievement, the guidance asks whether to register it as a formal goal, while SeedPromptIfEmpty inserts it only for the first time
// only, so existing libraries with a prior version won't receive it. Use version management to [append a new version] and switch to it (ResetPromptToDefault); the old version remains
// preserved in history, so if the user has customized it, they can recover it from the version records. Guarded by a settings flag → runs only once. Fresh libraries need no handling
// (SeedPromptIfEmpty has seeded the latest default). Fully isomorphic with reseedGoalsPrompt.
func (s *Server) reseedMainAgentPrompt() {
	const flag = "mainagent_prompt_goalless_intent_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // Attempt only once, regardless of success or failure
	a, err := s.m.pg.GetAgentByKey("mainagent")
	if err != nil || a == nil {
		return // When a fresh library has no agent row yet, seedPrompts will directly seed the latest default, so this migration is not needed
	}
	tmpl := agent.BuiltinPromptSeeds()["mainagent"]
	if tmpl == "" {
		return
	}
	// For a brand-new library, seedPrompts has already seeded the latest defaults → the current version already equals the code default, so there is no need to append a duplicate version.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] mainagent prompt reset to new default failed: %v", err)
		return
	}
	log.Printf("[prompts] mainagent prompt appended new default version (asks to create a goal after goals are met; one-time)")
}

// reseedPlannerPrompt refreshes the planner prompt to the [current code default]: the default body underwent a streamlined restructuring, and 'restraint' was downgraded to
// Deduplicate only; add "depth over coverage" and "hard floor: if the goal is unmet and no run is in progress, output is required"; add an upper bound to the negative-conclusion review.
// v3 adds the third legitimate reason to produce no intents (environmental
// absence) and makes report_blocked the correct move when the target is
// unreachable, instead of another availability check.
// Each time there is a substantive change by default, bump the flag below so that existing legacy databases get re-seeded once more. SeedPromptIfEmpty only inserts on first seed, so databases that already have versions won't receive it; hence version management is used.
// [Append a new version] and switch to it (ResetPromptToDefault). The old version is still kept in history, so if the user has customized it, they can recover it from the version records.
// Recovery. Settings flag guard → run only once. No handling needed for a fresh database (SeedPromptIfEmpty already seeds the latest defaults). And
// reseedGoalsPrompt, fully isomorphic.
func (s *Server) reseedPlannerPrompt() {
	const flag = "planner_prompt_operator_block_v3"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // Attempt only once, regardless of success or failure
	a, err := s.m.pg.GetAgentByKey("planner")
	if err != nil || a == nil {
		return // When a fresh library has no agent row yet, seedPrompts will directly seed the latest default, so this migration is not needed
	}
	tmpl := agent.BuiltinPromptSeeds()["planner"]
	if tmpl == "" {
		return
	}
	// For a brand-new library, seedPrompts has already seeded the latest defaults → the current version already equals the code default, so there is no need to append a duplicate version.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] planner prompt reset to new default failed: %v", err)
		return
	}
	log.Printf("[prompts] planner prompt appended new default version (environmental absence is a legitimate zero-intent reason; report_blocked when the target is unreachable; one-time)")
}

// reseedWorkerPrompt resets the worker prompt to the current code default—the default body's record_fact section removes the sentence "For negative conclusions,
// write observations + tentative reading", and decouples confidence (observed/inferred) from "whether all means for this intent have been exhausted" (these tend to mislead the planner),
// and also tightens the facts array's itemization to only the very few exceptions that are "completely independent and cannot be merged". Bump the flag to v3 so existing legacy databases get re-seeded once more.
// SeedPromptIfEmpty only inserts on first seed, so databases that already have versions won't receive it; hence version management is used to [append a new version] and switch to it. The old version is still kept in history and can be recovered.
// settings flag guard → runs only once. Fresh libraries need no handling. Fully isomorphic with reseedGoalsPrompt.
func (s *Server) reseedWorkerPrompt() {
	const flag = "worker_prompt_compact_v4"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // Attempt only once, regardless of success or failure
	a, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || a == nil {
		return // When a fresh library has no agent row yet, seedPrompts will directly seed the latest default, so this migration is not needed
	}
	tmpl := agent.BuiltinPromptSeeds()["worker"]
	if tmpl == "" {
		return
	}
	// For a brand-new library, seedPrompts has already seeded the latest defaults → the current version already equals the code default, so there is no need to append a duplicate version.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] worker prompt reset to new default failed: %v", err)
		return
	}
	log.Printf("[prompts] worker prompt appended new default version (context section narrowed to list_assets/list_findings, removed list_facts/node_detail/asset_neighbors; one-time)")
}

// reporterToolCallMessage must unconditionally require reading get_finding_traffic once before writing the report.
// This tool is read-only and "does not depend on the capture switch"; auto-bound evidence can be read whether capture is on or off, as can manually bound evidence. If here
// it were written as "read only when auto-binding is enabled," then under the default-off configuration the reporter would not pass evidence_version,
// and SetFindingReportVersionByNodeID would fall back to the legacy semantics and write -1, so the vulnerability details and Markdown export
// would permanently show "evidence changed, report pending update," and the UI has no entry point that could clear it.
const reporterToolCallMessage = "A vulnerability was just recorded by report_finding above. Read finding_id (the standalone vulnerability record ID) and finding_node_id (the exploration node ID) from the returned JSON. " +
	"First call get_finding_traffic(finding_id) to read the current evidence list and its version (an empty list is normal; still write the report). " +
	"If the run guide enables auto-binding, verify and link this vulnerability's traffic before reading. Use finding_node_id for node details. " +
	"Finally call update_finding_report(finding_id=finding_node_id, report, evidence_version=the version actually read) to save. " +
	"evidence_version must be passed, otherwise the report stays permanently marked as pending update. Do not mix the two ID types."

// Legacy trigger message (0.3.8 and earlier). Only records that are still byte-for-byte identical to it are overwritten by the migration; user-modified ones are left as they are.
const reporterToolCallMessageV1 = "\u4e0a\u9762\u521a\u6709\u4e00\u4e2a\u6f0f\u6d1e\u88ab report_finding \u767b\u8bb0\u3002\u8bf7\u4ece\u89e6\u53d1\u4e0a\u4e0b\u6587\u91cc\u53d6\u51fa finding_id" +
	"\uff08\u5de5\u5177\u8fd4\u56de \"finding recorded: <id>\" \u91cc\u7684\u6570\u5b57\uff09\u4e0e\u4efb\u52a1 id\uff0c\u6309\u4f60\u7684\u804c\u8d23\u64b0\u5199\u8be5\u6f0f\u6d1e\u7684\u8be6\u7ec6\u62a5\u544a\uff0c" +
	"\u6700\u540e\u8c03\u7528 update_finding_report(finding_id, report) \u4fdd\u5b58\u3002"

// Previous default message (the version current before the English conversion). Again, migrate only records that are unchanged verbatim.
const reporterToolCallMessageV2 = "\u4e0a\u9762\u521a\u6709\u4e00\u4e2a\u6f0f\u6d1e\u88ab report_finding \u767b\u8bb0\u3002\u8bf7\u8bfb\u53d6\u8fd4\u56de JSON \u7684 finding_id\uff08\u72ec\u7acb\u6f0f\u6d1e\u8bb0\u5f55 ID\uff09\u4e0e finding_node_id\uff08\u63a2\u7d22\u8282\u70b9 ID\uff09\uff0c" +
	"\u5148\u7528 get_finding_traffic(finding_id) \u8bfb\u53d6\u5f53\u524d\u8bc1\u636e\u6e05\u5355\u53ca\u5176 version\uff08\u7a7a\u6e05\u5355\u662f\u6b63\u5e38\u60c5\u51b5\uff0c\u7167\u5e38\u5199\u62a5\u544a\uff09\uff1b" +
	"\u82e5\u8fd0\u884c\u6307\u5f15\u542f\u7528\u81ea\u52a8\u7ed1\u5b9a\uff0c\u5728\u8bfb\u53d6\u524d\u5148\u6838\u5b9e\u5e76\u5173\u8054\u672c\u6b21\u6f0f\u6d1e\u7684\u6d41\u91cf\u3002\u8282\u70b9\u8be6\u60c5\u4f7f\u7528 finding_node_id\u3002" +
	"\u6700\u540e\u8c03\u7528 update_finding_report(finding_id=finding_node_id, report, evidence_version=\u5b9e\u9645\u8bfb\u53d6\u7248\u672c) \u4fdd\u5b58\uff0c" +
	"evidence_version \u5fc5\u987b\u4f20\uff0c\u5426\u5219\u62a5\u544a\u4f1a\u88ab\u6c38\u4e45\u6807\u8bb0\u4e3a\u5f85\u66f4\u65b0\u3002\u4e0d\u8981\u6df7\u7528\u4e24\u79cd\u7f16\u53f7\u3002"

// upgradeReporterTriggerMessage refreshes reporter trigger messages in old databases that still contain the default text to the new version.
// seedReporterAgent is guarded by reporter_agent_seed_v1 and only writes the trigger when a new agent is created, so
// upgraded databases do not receive the new wording—the tool schema is backfilled by seedFindingTrafficTools with
// evidence_version, but nothing tells the reporter to use it. One-time, and only covers copy that has not been modified.
func (s *Server) upgradeReporterTriggerMessage() {
	const flag = "reporter_trigger_message_english_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // Try only once
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] failed to read triggers: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || (t.ToolCallMessage != reporterToolCallMessageV1 && t.ToolCallMessage != reporterToolCallMessageV2) {
			continue // If the user has modified it or it is not a finding trigger, leave it alone.
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] failed to upgrade trigger message: %v", err)
			return
		}
		log.Printf("[reporter] trigger message upgraded to read and return evidence_version")
	}
}

// reporterAgentName and reporterAgentDescription are display-only labels for the seeded
// reporter agent. They render only in the agents UI (agentDTO, server_mgmt.go) and feed no
// prompt or agent selection. The trigger is OnToolCall-based, so the reporter is referenced
// by key "reporter", never by display name.
const reporterAgentName = "Reporter"
const reporterAgentDescription = "Writes detailed vulnerability reports: triggered automatically when a vulnerability is recorded. It reviews the evidence and execution history, then saves a Markdown report on that vulnerability."

// Shipped labels before the English pass; used only to recognise untouched seeded rows.
const reporterAgentNameV1 = "\ubcf4\uace0\uc11c \uc791\uc131"
const reporterAgentDescriptionV1 = "\ucde8\uc57d\uc810 \uc0c1\uc138 \ubcf4\uace0\uc11c \uc791\uc131: \ucde8\uc57d\uc810\uc744 \ubc1c\uacac\ud558\uba74 \uc790\ub3d9\uc73c\ub85c \ud2b8\ub9ac\uac70\ub418\uc5b4, \uc99d\uac70\uc640 \uc2e4\ud589 \uacfc\uc815\uc744 \uc870\ud68c\ud55c \ub4a4 Markdown \ubcf4\uace0\uc11c\ub97c \uc791\uc131\ud574 \ud574\ub2f9 \ucde8\uc57d\uc810\uc5d0 \uae30\ub85d\ud569\ub2c8\ub2e4."

// seedReporterAgent seeds a "Reporter" custom agent (builtin=false, editable/deletable in the UI):
// Binds update_finding_report plus task query tools and attaches a "fire when report_finding is called"
// trigger—each registered vulnerability wakes it to write a detailed report. One-time (guarded by a settings flag): not recreated after the user deletes it.
// Dependency: the orchestration tools were already stored via SeedTool above this function, so the binding works.
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // Attempt only once, regardless of success or failure

	if exist, _ := s.m.pg.GetAgentByKey("reporter"); exist != nil {
		return // The key is already taken (manually created by the user) — do not overwrite it
	}
	a, err := s.m.pg.CreateAgent("reporter", reporterAgentName, reporterAgentDescription)
	if err != nil {
		log.Printf("[reporter] failed to create agent: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] seed prompt failed: %v", err)
	}
	// Trigger run strategy: parallel + none — one vulnerability, one report; multiple finding entries are written concurrently, each to its own file.
	// merge must be none: otherwise (the default is all), a wave of finding would be merged into a single run, and parallelism would be pointless.
	// maxParallel=5: at most 5 report sessions at the same time, to avoid too many LLM calls at once.
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] failed to set trigger run policy: %v", err)
	}
	// Bind the tools it needs: write reports + read evidence/execution process/situational awareness.
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] failed to bind tools: %v", err)
	}
	// Trigger: fires when report_finding is called (the tool returns "finding recorded: <id>" with finding_id,
	// the task id is also included in the trigger message).
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	}); err != nil {
		log.Printf("[reporter] failed to create trigger: %v", err)
	}
	log.Printf("[reporter] pre-configured the \"%s\" agent + finding trigger", reporterAgentName)
}

// relabelReporterAgent rewrites the seeded reporter's display name and description to the
// English labels independently: each field changes only while it still equals its
// original shipped value. This runs once and leaves the prompt body untouched.
func (s *Server) relabelReporterAgent() {
	const flag = "reporter_agent_english_label_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	a, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || a == nil {
		return
	}
	name, desc := a.Name, a.Description
	if name == reporterAgentNameV1 {
		name = reporterAgentName
	}
	if desc == reporterAgentDescriptionV1 {
		desc = reporterAgentDescription
	}
	if name == a.Name && desc == a.Description {
		return
	}
	if err := s.m.pg.UpdateAgentMeta("reporter", name, desc); err != nil {
		log.Printf("[reporter] failed to update label: %v", err)
	}
}

// seedAutoReportFindingBinding adds "auto" to report_finding's binding ONCE so
// conversation-context agents can call it without requiring an intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] report_finding default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerDefaultBindings adds "planner" to report_finding's binding ONCE
// (guarded by a settings flag), so existing DBs — whose report_finding row was
// seeded as worker-only — also let the planner record findings. Fresh DBs already
// get it via PlannerTools(); this only backfills without overriding a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] report_finding default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedMainAgentKillWorkBinding gives existing deployments the operator's stop
// tool without undoing a later deliberate unbind.
func (s *Server) seedMainAgentKillWorkBinding() {
	const flag = "mainagent_kill_work_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("mainagent", []string{"kill_work"}); err != nil {
		log.Printf("[mainagent] kill_work default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerListAssetsBinding adds "planner" to list_assets's binding ONCE
// (guarded by a settings flag), so existing DBs — whose list_assets row was seeded
// as auto/pentest-only — also let the planner query the asset store by DSL. Fresh
// DBs already get it via PlannerTools(); this only backfills without overriding a
// user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] list_assets default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedCompanyScopeRebind changes add_company_scope's default binding ONCE on
// existing DBs (guarded by a settings flag): the tool moves off worker and onto
// planner — defining a company's asset scope is a planning/main/auto concern, not
// something a worker does mid-exploration. Fresh DBs already get planner via
// PlannerTools() and lack worker via WorkerTools(); this only backfills old rows.
// One-shot + flag-guarded so a user who later re-binds worker isn't overridden.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // Switch the default binding for worker→planner
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] add_company_scope default binding failed: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] add_company_scope unbind failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadToolsUnbind strips the read-context tools off worker's default
// binding ONCE on existing DBs (guarded by a settings flag): a worker executes one
// intent and writes back — reading facts/companies and listing all workers' traces is
// a planning/main concern, not the executor's. Fresh DBs already lack these via
// WorkerTools(); this only backfills old rows without overriding a user who
// deliberately re-binds worker. Each RemoveAgentFromTool is per-tool +
// membership-guarded, so planner/mainagent bindings of the same tool are untouched.
//
// NOTE: search_all_worker_traces / get_worker_trace / node_detail are intentionally NOT
// unbound — worker owns them for cross-work look-back + node drill-down (see WorkerTools).
// They used to be in this list back when worker lacked them; seedWorkerReadbackRebind
// repairs DBs whose old run stripped them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] %s failed to unbind from worker: %v", k, err)
			return // If it fails, do not set the flag, so it retries on the next startup
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadbackRebind re-binds the cross-work look-back / drill-down tools onto
// worker ONCE (guarded by a settings flag): an earlier seedWorkerReadToolsUnbind wrongly
// stripped search_all_worker_traces / get_worker_trace / node_detail from worker after
// they had been added to WorkerTools(), so any DB that ran that migration lost them.
// Fresh DBs already have them via WorkerTools() and this is a harmless no-op there.
// One-shot + flag-guarded so a user who later deliberately unbinds them isn't overridden.
func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2: append node_detail
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] failed to backfill look-back/detail tool bindings: %v", err)
		return // If it fails, do not set the flag, so it retries on the next startup
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedAutoDefaultBindings adds "auto" to the task-op + platform tools' bindings
// ONCE (guarded by a settings flag), so existing DBs whose tool rows were seeded
// before Auto existed still give Auto its default toolset — without re-adding it
// after a user deliberately unbinds.
func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3" // v3: replace old asset tool names, add insert_assets/add_company_scope
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	// Asset tools: Auto operations on the platform often need to view/register assets and manage company scope.
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] default binding failed: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
