package server

import (
	"context"
	"errors"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
)

func newBudgetTestTask(t *testing.T, m *Manager) *Task {
	t.Helper()
	task, err := m.CreateTask("budget slice", "exercise the token/turn budget", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, task.ID) })
	return task
}

func insertBudgetUsage(t *testing.T, m *Manager, taskID string, input, output int) {
	t.Helper()
	if _, err := m.pg.Exec(`INSERT INTO llm_usage(task_id, worker, model, input_tokens, output_tokens) VALUES ($1,'worker','fixture',$2,$3)`, taskID, input, output); err != nil {
		t.Fatal(err)
	}
}

// Default (off): no ledger is created and scheduling is unchanged.
func TestBudgetOffHasNoEffect(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	withSetting(t, m, settingBudgetEnforce, "false")
	task := newBudgetTestTask(t, m)

	e := NewEngine(m)
	if ledger := e.syncBudget(task); ledger != nil {
		t.Fatalf("budget off created a ledger: %+v", ledger)
	}
	if e.budgetBlocked(task) {
		t.Fatal("budget off blocked dispatch")
	}
}

// Spend already recorded in llm_usage counts after a restart.
func TestBudgetRestoresFromUsageOnRestart(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	withSetting(t, m, settingBudgetEnforce, "true")
	withSetting(t, m, settingBudgetTaskTokens, "1000000")
	withSetting(t, m, settingBudgetTaskTurns, "0")
	task := newBudgetTestTask(t, m)
	insertBudgetUsage(t, m, task.ID, 400_000, 100_000)
	insertBudgetUsage(t, m, task.ID, 200_000, 50_000)

	first := NewEngine(m).syncBudget(task)
	if first == nil {
		t.Fatal("budget on produced no ledger")
	}
	st := first.State()
	if st.Spent.Tokens != 750_000 || st.Spent.Turns != 2 {
		t.Fatalf("restored spend = %+v, want 750000 tokens / 2 turns", st.Spent)
	}

	// Simulated process restart: a new engine has no in-memory ledger and must
	// restore the same totals from llm_usage.
	second := NewEngine(m).syncBudget(task)
	if got := second.State().Spent; got.Tokens != 750_000 || got.Turns != 2 {
		t.Fatalf("spend after restart = %+v, want 750000 / 2", got)
	}
}

// The ceiling cancels a run with a named cause id, for the intent and the task
// budget alike.
func TestBudgetCancelsAtCeilingWithNamedCause(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	withSetting(t, m, settingBudgetEnforce, "true")
	withSetting(t, m, settingBudgetTaskTokens, "0")
	withSetting(t, m, settingBudgetIntentTokens, "100")
	withSetting(t, m, settingBudgetIntentTurns, "0")
	task := newBudgetTestTask(t, m)
	e := NewEngine(m)

	ledger := e.syncBudget(task)
	if ledger == nil {
		t.Fatal("budget on produced no ledger")
	}
	since := e.llmUsageMaxID(task.ID)
	meter := ledger.StartIntent()
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	insertBudgetUsage(t, m, task.ID, 90, 60) // 150 tokens > intent ceiling of 100
	e.budgetTick(task.ID, ledger, meter, since, cancel)
	if !errors.Is(context.Cause(ctx), agent.AbortIntentBudgetExhausted) {
		t.Fatalf("cause = %v, want AbortIntentBudgetExhausted", context.Cause(ctx))
	}
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "intent_budget_exhausted" {
		t.Fatalf("abort reason = %q ok=%v, want intent_budget_exhausted", code, ok)
	}

	// Task lifetime ceiling: 100 tokens + the 20000-token reserve floor.
	taskLedger := agent.NewBudgetLedger(agent.NewBudget(100, 0), agent.NewBudget(0, 0))
	taskMeter := taskLedger.StartIntent()
	taskSince := e.llmUsageMaxID(task.ID)
	ctx2, cancel2 := context.WithCancelCause(context.Background())
	defer cancel2(nil)
	insertBudgetUsage(t, m, task.ID, 20_000, 10_000)
	e.budgetTick(task.ID, taskLedger, taskMeter, taskSince, cancel2)
	if !errors.Is(context.Cause(ctx2), agent.AbortTaskBudgetExhausted) {
		t.Fatalf("cause = %v, want AbortTaskBudgetExhausted", context.Cause(ctx2))
	}
	if code, _, _, _ := agent.AbortReason(ctx2); code != "task_budget_exhausted" {
		t.Fatalf("abort reason = %q, want task_budget_exhausted", code)
	}
}
