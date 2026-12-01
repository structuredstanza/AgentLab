package agent

import (
	"context"
	"iter"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/norma/llm"
	actool "github.com/structuredstanza/norma/tool"
)

type stubCompactorProvider struct{}

func (stubCompactorProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (stubCompactorProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role:    llm.RoleAssistant,
		Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "consolidated finding"}},
	}, "end_turn", llm.Usage{}, nil
}

func TestPlannerTodoStoreResolverSurvivesRebuild(t *testing.T) {
	shared := actool.NewTodoStore()
	p1 := NewPlanner(nil, "m", t.TempDir(), nil, 0, 2)
	p1.SetTodoStoreResolver(func(int64) *actool.TodoStore { return shared })
	if _, err := p1.todoFor(77).Tool().Call(context.Background(), []byte(`{"todos":[{"content":"step 1","status":"pending"}]}`), nil); err != nil {
		t.Fatalf("TodoWrite failed: %v", err)
	}

	p2 := NewPlanner(nil, "m", t.TempDir(), nil, 0, 2)
	p2.SetTodoStoreResolver(func(int64) *actool.TodoStore { return shared })
	got := p2.todoFor(77).List()
	if len(got) != 1 || got[0].Content != "step 1" {
		t.Fatalf("rebuilt planner lost shared TodoStore: %+v", got)
	}
}

func TestPlannerTrimmedDefaultToolsExcludeWriteAndShell(t *testing.T) {
	trimmed := defaultToolsExcept("Write", "Edit", "MultiEdit", "Bash", "Sleep")
	have := map[string]bool{}
	for _, tool := range trimmed {
		have[tool.Name()] = true
	}
	for _, forbidden := range []string{"Write", "Edit", "MultiEdit", "Bash", "Sleep"} {
		if have[forbidden] {
			t.Errorf("trimmed planner default tools must not include %s", forbidden)
		}
	}
	for _, want := range []string{"Read", "LS", "Glob", "Grep"} {
		if !have[want] {
			t.Errorf("trimmed planner default tools missing read-only tool %s", want)
		}
	}
}

func TestWorkerSystemStaticPrefixAndTailOrdering(t *testing.T) {
	dir := t.TempDir()
	static := workerStaticSystem("", "", dir)
	if strings.Contains(static, "dedicated working directory") {
		t.Fatalf("workerStaticSystem must not embed per-intent runDir: %q", static)
	}
	runDirA := ensureRunDir(dir, 1, 10)
	runDirB := ensureRunDir(dir, 1, 20)
	fullA := workerSystem("", "", dir, runDirA)
	fullB := workerSystem("", "", dir, runDirB)
	if !strings.HasPrefix(fullA, static) || !strings.HasPrefix(fullB, static) {
		t.Fatal("workerSystem must keep workerStaticSystem as its invariant prefix")
	}
	if !strings.Contains(fullA, runDirA) || !strings.Contains(fullB, runDirB) {
		t.Fatal("workerSystem missing per-intent runDir tail")
	}
}

func TestCompactorHooksCountLLMCalls(t *testing.T) {
	c := NewCompactor(stubCompactorProvider{}, "m")
	begins, ends := 0, 0
	c.SetHooks(CompactorHooks{
		BeginLLM: func() { begins++ },
		EndLLM:   func() { ends++ },
	})
	nodes := []cgNode{intent(1, "done"), fact(2)}
	g := newColdGraph(nodes, []cgEdge{yields(1, 2)})
	byID := map[int64]*db.Node{
		1: {ID: 1, Kind: db.KindIntent, State: "done", Payload: []byte(`{"summary":"probe"}`)},
		2: {ID: 2, Kind: db.KindFact, State: "confirmed", Payload: []byte(`{"summary":"ok"}`)},
	}
	body, err := c.compress(context.Background(), g, block{Members: []int64{1, 2}}, byID)
	if err != nil || body != "consolidated finding" {
		t.Fatalf("compress=(%q, %v)", body, err)
	}
	if begins != 1 || ends != 1 {
		t.Fatalf("LLM hook counts begins=%d ends=%d, want 1/1", begins, ends)
	}
}
