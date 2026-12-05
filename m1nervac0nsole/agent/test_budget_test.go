package agent

import (
	"context"
	"errors"
	"iter"
	"testing"

	"github.com/structuredstanza/norma/llm"
)

// No budget configured (off or every dimension unlimited) changes nothing.
func TestBudgetOffIsNilAndInert(t *testing.T) {
	if l := NewBudgetLedger(NewBudget(0, 0), NewBudget(0, 0)); l != nil {
		t.Fatalf("NewBudgetLedger with no caps = %+v, want nil", l)
	}
	var l *BudgetLedger
	l.RestoreSpend(Spend{Tokens: 100, Turns: 1}) // must not panic
	if st := l.State(); st.Dispatch || st.HardExhausted {
		t.Fatalf("nil ledger state = %+v, want inert", st)
	}
	var m *IntentMeter
	if m.Exhausted() {
		t.Fatal("nil intent meter must not report exhaustion")
	}
}

// The intent ceiling stops the run at its configured tokens/turns.
func TestIntentMeterStopsAtCeiling(t *testing.T) {
	ledger := NewBudgetLedger(NewBudget(0, 0), NewBudget(100, 3))
	m := ledger.StartIntent()
	if m.Exhausted() {
		t.Fatal("fresh intent meter is already exhausted")
	}
	m.Record(llm.Usage{InputTokens: 60, OutputTokens: 39})
	if m.Exhausted() {
		t.Fatal("99/100 tokens must still be available")
	}
	m.Record(llm.Usage{InputTokens: 1})
	if !m.Exhausted() {
		t.Fatalf("100/100 tokens must exhaust the intent (remaining=%+v)", m.Remaining())
	}

	turns := NewBudgetLedger(NewBudget(0, 0), NewBudget(0, 2)).StartIntent()
	turns.Record(llm.Usage{InputTokens: 1})
	turns.Record(llm.Usage{InputTokens: 1})
	if !turns.Exhausted() {
		t.Fatalf("2/2 turns must exhaust the intent (remaining=%+v)", turns.Remaining())
	}
}

// Spend restored from llm_usage after a restart counts against the task budget.
func TestBudgetRestoresSpentTotals(t *testing.T) {
	ledger := NewBudgetLedger(NewBudget(1000, 10), NewBudget(0, 0))
	ledger.RestoreSpend(Spend{Tokens: 600, Turns: 4})
	st := ledger.State()
	if st.Spent.Tokens != 600 || st.Spent.Turns != 4 {
		t.Fatalf("restored spend = %+v, want 600/4", st.Spent)
	}
	if st.Remaining.Tokens != 400 || st.Remaining.Turns != 6 {
		t.Fatalf("remaining = %+v, want 400/6", st.Remaining)
	}
	// SyncSpent is monotonic: an older, smaller read must not refund budget.
	ledger.SyncSpent(Spend{Tokens: 100, Turns: 1})
	if got := ledger.State().Spent; got.Tokens != 600 || got.Turns != 4 {
		t.Fatalf("SyncSpent lowered spend to %+v", got)
	}
}

// The worker's MaxTurns is clamped to the intent's remaining turn budget.
func TestWorkerTurnCapClampsToIntentBudget(t *testing.T) {
	ledger := NewBudgetLedger(NewBudget(0, 0), NewBudget(0, 5))
	m := ledger.StartIntent()
	m.Record(llm.Usage{InputTokens: 1})
	m.Record(llm.Usage{InputTokens: 1}) // 3 turns left
	w := &Worker{maxTurns: 40}
	if got := w.turnCap(WithIntentMeter(context.Background(), m)); got != 3 {
		t.Fatalf("worker turnCap = %d, want 3", got)
	}
	if got := (&Worker{maxTurns: 40}).turnCap(context.Background()); got != 40 {
		t.Fatalf("worker turnCap without a meter = %d, want 40", got)
	}
}

type budgetProviderStub struct{ calls int }

func (p *budgetProviderStub) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	return llm.Message{Role: llm.RoleAssistant}, "stop", llm.Usage{}, nil
}

func (p *budgetProviderStub) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) { p.calls++ }
}

// Once lifetime spend has consumed the task budget and its reserve, the planner
// provider refuses to send another request.
func TestPlanningBudgetProviderStopsAtHardCeiling(t *testing.T) {
	ledger := NewBudgetLedger(NewBudget(100, 0), NewBudget(0, 0))
	meter := ledger.StartPlannerRound(false)
	stub := &budgetProviderStub{}
	prov := WithPlanningBudget(stub, meter)
	if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{}); err != nil {
		t.Fatalf("under budget: %v", err)
	}
	// Task budget 100 + reserve floor 20000 -> hard exhausted at 20100.
	ledger.SyncSpent(Spend{Tokens: 20_100, Turns: 200})
	if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{}); !errors.Is(err, ErrTaskBudgetExhausted) {
		t.Fatalf("over budget err = %v, want ErrTaskBudgetExhausted", err)
	}
	if stub.calls != 1 {
		t.Fatalf("provider called %d times, want 1 (the over-budget call must not reach it)", stub.calls)
	}
}
