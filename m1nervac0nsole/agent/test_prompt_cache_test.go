package agent

import (
	"context"
	"encoding/json"
	"iter"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/norma/llm"
)

type captureStaticProvider struct {
	reqs []llm.CompletionRequest
}

func (p *captureStaticProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.reqs = append(p.reqs, req)
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p *captureStaticProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.reqs = append(p.reqs, req)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockText, Text: "ok"}}}, "end_turn", llm.Usage{}, nil
}

func TestBaseAgentOptionsSetsMaxToolOutputChars(t *testing.T) {
	opts := baseAgentOptions(baseAgentSpec{WorkingDir: t.TempDir()})
	if opts.MaxToolOutputChars != 8000 {
		t.Fatalf("MaxToolOutputChars = %d, want 8000", opts.MaxToolOutputChars)
	}
}

func TestPromptCacheStaticPrefixInvariance(t *testing.T) {
	prev := PromptOverride
	PromptOverride = nil
	t.Cleanup(func() { PromptOverride = prev })

	dir := t.TempDir()
	lessons := "## Prior evidence\n- [positive, 1 evidence] auth: verify RBAC boundary"

	pSys1, pBound1 := buildPlannerSystem("verify auth", dir, dir, "", DeferredInfo{}, lessons)
	pSys2, pBound2 := buildPlannerSystem("verify auth", dir, dir, "", DeferredInfo{}, lessons)
	if pBound1 <= 0 || pBound1 != pBound2 {
		t.Fatalf("planner DynamicBoundary = %d, %d (want > 0 and equal)", pBound1, pBound2)
	}
	if !slices.Equal(pSys1[:pBound1], pSys2[:pBound2]) {
		t.Fatalf("planner static prefix changed across runs:\n1: %q\n2: %q", pSys1[:pBound1], pSys2[:pBound2])
	}
	if len(pSys1) <= pBound1 || !strings.Contains(pSys1[pBound1], "Prior evidence") {
		t.Fatalf("expected lessonsBlock after DynamicBoundary in planner system, got %v (boundary=%d)", pSys1, pBound1)
	}

	intent1 := &db.Node{ID: 101, Payload: json.RawMessage(`{"summary":"first intent"}`)}
	intent2 := &db.Node{ID: 102, Payload: json.RawMessage(`{"summary":"second intent"}`)}
	wSys1, wBound1 := buildWorkerSystem("127.0.0.1:8788", "/ca.pem", dir, "", "", DeferredInfo{}, lessons, filepath.Join(dir, "i101"), intent1, "mem1")
	wSys2, wBound2 := buildWorkerSystem("127.0.0.1:8788", "/ca.pem", dir, "", "", DeferredInfo{}, lessons, filepath.Join(dir, "i102"), intent2, "mem2")
	if wBound1 <= 0 || wBound1 != wBound2 {
		t.Fatalf("worker DynamicBoundary = %d, %d (want > 0 and equal)", wBound1, wBound2)
	}
	if !slices.Equal(wSys1[:wBound1], wSys2[:wBound2]) {
		t.Fatalf("worker static prefix changed across runs:\n1: %q\n2: %q", wSys1[:wBound1], wSys2[:wBound2])
	}
	if len(wSys1) <= wBound1 || !strings.Contains(wSys1[wBound1], "Prior evidence") {
		t.Fatalf("expected lessonsBlock after DynamicBoundary in worker system, got %v (boundary=%d)", wSys1, wBound1)
	}
}

func TestConsecutivePlanAndWorkerStaticPrefixWithDB(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("cache invariance", "verify static prefix")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)

	dir := t.TempDir()
	prov := &captureStaticProvider{}
	lessons := "## Prior evidence\n- [positive, 1 evidence] check: keep static prefix stable"

	pl := NewPlanner(prov, "mock-model", dir, nil, 128000, 1)
	pl.SetLessonsBlock(lessons)
	if _, _, err := pl.Plan(context.Background(), expID, nil, ts, "verify static prefix", nil, nil); err != nil {
		t.Fatalf("first Plan failed: %v", err)
	}
	if _, _, err := pl.Plan(context.Background(), expID, nil, ts, "verify static prefix", nil, nil); err != nil {
		t.Fatalf("second Plan failed: %v", err)
	}
	if len(prov.reqs) < 2 {
		t.Fatalf("expected at least 2 planner requests, got %d", len(prov.reqs))
	}
	r1, r2 := prov.reqs[0], prov.reqs[1]
	if r1.DynamicBoundary <= 0 || r1.DynamicBoundary != r2.DynamicBoundary {
		t.Fatalf("planner DynamicBoundary mismatch: %d vs %d", r1.DynamicBoundary, r2.DynamicBoundary)
	}
	if !slices.Equal(r1.System[:r1.DynamicBoundary], r2.System[:r2.DynamicBoundary]) {
		t.Fatalf("planner static prefix changed across consecutive Plan() calls")
	}

	prov.reqs = nil
	id1, err := ts.AddNode(db.KindIntent, map[string]any{"summary": "intent A"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := ts.AddNode(db.KindIntent, map[string]any{"summary": "intent B"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	wk := NewWorker(prov, "mock-model", dir, nil, 128000, 1)
	wk.SetLessonsBlock(lessons)
	if _, err := wk.ExecuteOutcome(context.Background(), "w1", expID, nil, ts, &db.Node{ID: id1, Payload: json.RawMessage(`{"summary":"intent A"}`)}, nil, nil, nil, nil); err != nil {
		t.Fatalf("first ExecuteOutcome failed: %v", err)
	}
	if _, err := wk.ExecuteOutcome(context.Background(), "w1", expID, nil, ts, &db.Node{ID: id2, Payload: json.RawMessage(`{"summary":"intent B"}`)}, nil, nil, nil, nil); err != nil {
		t.Fatalf("second ExecuteOutcome failed: %v", err)
	}
	if len(prov.reqs) < 2 {
		t.Fatalf("expected at least 2 worker requests, got %d", len(prov.reqs))
	}
	w1, w2 := prov.reqs[0], prov.reqs[1]
	if w1.DynamicBoundary <= 0 || w1.DynamicBoundary != w2.DynamicBoundary {
		t.Fatalf("worker DynamicBoundary mismatch: %d vs %d", w1.DynamicBoundary, w2.DynamicBoundary)
	}
	if !slices.Equal(w1.System[:w1.DynamicBoundary], w2.System[:w2.DynamicBoundary]) {
		t.Fatalf("worker static prefix changed across consecutive ExecuteOutcome() calls")
	}
}
