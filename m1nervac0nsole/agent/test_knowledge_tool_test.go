package agent

import (
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/structuredstanza/norma/tool"
)

func TestKnowledgeLookupTechniqueID(t *testing.T) {
	res, err := knowledgeLookupRun(t.Context(), json.RawMessage(`{"source":"attack","query":"T1190"}`))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	out := res.Flatten()
	for _, want := range []string{`"T1190"`, "Exploit Public-Facing Application", "attack.mitre.org"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q: %s", want, out)
		}
	}
}

func TestKnowledgeLookupCWEID(t *testing.T) {
	res, err := knowledgeLookupRun(t.Context(), json.RawMessage(`{"source":"cwe","query":"CWE-89"}`))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), `"CWE-89"`) {
		t.Errorf("output does not contain CWE-89: %s", res.Flatten())
	}
}

func TestKnowledgeLookupWSTGID(t *testing.T) {
	res, err := knowledgeLookupRun(t.Context(), json.RawMessage(`{"source":"wstg","query":"WSTG-ATHN-01"}`))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "Default Credentials") {
		t.Errorf("output does not contain the WSTG name: %s", res.Flatten())
	}
}

func TestKnowledgeLookupKeyword(t *testing.T) {
	res, err := knowledgeLookupRun(t.Context(), json.RawMessage(`{"source":"wstg","query":"default credentials","limit":3}`))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "WSTG-ATHN-01") {
		t.Errorf("output does not contain WSTG-ATHN-01: %s", res.Flatten())
	}
}

// An unknown id is a normal empty result, not a tool error: the model can then
// broaden the query instead of treating the lookup as broken.
func TestKnowledgeLookupUnknownIDIsEmpty(t *testing.T) {
	res, err := knowledgeLookupRun(t.Context(), json.RawMessage(`{"source":"attack","query":"T9999"}`))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.IsError {
		t.Fatalf("unknown id returned a tool error: %s", res.Flatten())
	}
	var out struct {
		Matches []json.RawMessage `json:"matches"`
		Total   int               `json:"total"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Total != 0 || len(out.Matches) != 0 {
		t.Fatalf("matches = %d total = %d, want an empty result", len(out.Matches), out.Total)
	}
}

func TestKnowledgeLookupLimitIsClamped(t *testing.T) {
	res, err := knowledgeLookupRun(t.Context(), json.RawMessage(`{"source":"cwe","query":"data","limit":100}`))
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	var out struct {
		Matches []map[string]any `json:"matches"`
		Total   int              `json:"total"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Matches) > 20 {
		t.Fatalf("matches = %d, want at most 20", len(out.Matches))
	}
	if out.Total <= len(out.Matches) {
		t.Fatalf("total = %d, matches = %d", out.Total, len(out.Matches))
	}
}

func TestKnowledgeLookupRunErrors(t *testing.T) {
	cases := []struct {
		name, in, want string
	}{
		{"unknown source", `{"source":"nope","query":"x"}`, "unknown knowledge source"},
		{"empty query", `{"source":"attack","query":"  "}`, "query is required"},
		{"invalid json", `{`, "invalid input"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res, err := knowledgeLookupRun(t.Context(), json.RawMessage(c.in))
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			if !res.IsError || !strings.Contains(res.Flatten(), c.want) {
				t.Fatalf("result = %q (isError=%v), want error containing %q", res.Flatten(), res.IsError, c.want)
			}
		})
	}
}

// The pack is embedded: the tool needs no task store, only a nil-store ToolSet.
func TestKnowledgeLookupToolIsReadOnlyWithoutStore(t *testing.T) {
	tool := (&ToolSet{}).knowledgeLookup()
	if tool.Name() != "knowledge_lookup" {
		t.Fatalf("name = %q", tool.Name())
	}
	if !tool.IsReadOnly(nil) {
		t.Fatal("tool is not read-only")
	}
}

// knowledge_lookup is seeded to the planner and the worker only. A main-agent
// chat, a goal decomposer or the task-less auto/pentest agents must not get it:
// its bindings are what the tool table and ToolResolve enforce.
func TestKnowledgeLookupSeededPlannerWorkerOnly(t *testing.T) {
	seeded := map[string][]string{}
	for _, s := range BuiltinToolSeeds() {
		seeded[s.Key] = s.Agents
	}
	agents := seeded["knowledge_lookup"]
	if len(agents) != 2 || agents[0] != "planner" || agents[1] != "worker" {
		t.Fatalf("knowledge_lookup seeded to %v, want [planner worker]", agents)
	}
	ts := NewToolSet(nil, "")
	if !hasTool(ts.PlannerTools(), "knowledge_lookup") {
		t.Fatal("PlannerTools does not expose knowledge_lookup")
	}
	if !hasTool(ts.WorkerTools(), "knowledge_lookup") {
		t.Fatal("WorkerTools does not expose knowledge_lookup")
	}
	for name, tools := range map[string][]actool.CoreTool{
		"mainagent": ts.MainAgentTools(),
		"auto":      {ts.addFinding(), ts.insertAssets(), ts.listAssets()},
		"pentest":   {ts.listAssets(), ts.addFinding()},
	} {
		if hasTool(tools, "knowledge_lookup") {
			t.Fatalf("%s exposes knowledge_lookup", name)
		}
	}
}

func hasTool(tools []actool.CoreTool, name string) bool {
	for _, tool := range tools {
		if tool.Name() == name {
			return true
		}
	}
	return false
}
