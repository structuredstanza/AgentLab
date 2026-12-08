package agent

import (
	"context"
	"fmt"
	"math"
	"sync"

	"github.com/structuredstanza/norma/harness"
	"github.com/structuredstanza/norma/llm"
)

// Hierarchical run budgets (opt-in, server setting budget_enforce). Levels:
// task -> intent (one worker run) -> planner round (counted inside the task).
// A child's effective budget is min(its own budget, the parent's remaining
// above the wrap-up reserve). Enforcement lives in server/engine.go: it syncs
// spend from the llm_usage ledger, refuses to dispatch once the task cannot
// afford the next run, and cancels a running intent with a named abort cause at
// its ceiling. Counting matches llm_usage: one turn per metered call (one row),
// tokens = input + output (cache buckets are already folded into InputTokens).

// Unlimited is the cap of a dimension with no budget (setting value 0 or unset).
const Unlimited int64 = math.MaxInt64

const (
	BudgetMarginPercent          = 5      // wrap-up reserve = max(5% of the task budget, floor)
	BudgetMarginMinTokens        = 20_000 // token floor of the reserve
	BudgetMarginMinTurns         = 2      // turn floor of the reserve
	DefaultWorkerEstimateTokens  = 50_000 // one worker run, until a worker of this task finished
	DefaultWorkerEstimateTurns   = 10
	DefaultPlannerEstimateTokens = 10_000 // one planner round, until a normal planner round finishes
	DefaultPlannerEstimateTurns  = 2
)

// Budget caps tokens and turns; a dimension equal to Unlimited has no cap.
type Budget struct{ Tokens, Turns int64 }

// Spend is what a level has consumed.
type Spend struct{ Tokens, Turns int64 }

// Abort reasons for the two budget ceilings. Engine cancellation sites attach
// them so the intent and task traces name the real initiator.
var (
	AbortTaskBudgetExhausted = cause("task_budget_exhausted", "The task token/turn budget was used up",
		"The task's configured token/turn budget (plus its wrap-up reserve) has been consumed. The running intent was cancelled at a clean boundary; nothing was corrupted, and the task ends as a normal budget stop rather than an error.")
	AbortIntentBudgetExhausted = cause("intent_budget_exhausted", "This intent's token/turn budget was used up",
		"This intent consumed its configured token/turn budget (or the task no longer had enough left to fund it). The run was cancelled; facts and findings already written back are kept, and the intent is settled exhausted so the planner can choose a different direction.")
)

// NewBudget builds a budget from configured values: <=0 means Unlimited.
func NewBudget(tokens, turns int64) Budget { return Budget{budgetCap(tokens), budgetCap(turns)} }

func budgetCap(n int64) int64 {
	if n <= 0 {
		return Unlimited
	}
	return n
}

// EffectiveBudget is the hierarchical calculator: per dimension, a child never
// gets more than its parent has left.
func EffectiveBudget(own, parentRemaining Budget) Budget {
	return Budget{min(own.Tokens, parentRemaining.Tokens), min(own.Turns, parentRemaining.Turns)}
}

// Remaining is the budget left after s (never negative; Unlimited stays Unlimited).
func (b Budget) Remaining(s Spend) Budget {
	return Budget{left(b.Tokens, s.Tokens), left(b.Turns, s.Turns)}
}

func left(capacity, spent int64) int64 {
	if capacity == Unlimited {
		return Unlimited
	}
	return max(capacity-spent, 0)
}

// WrapupMargin is the reserve kept for the forced wrap-up (0 when unlimited).
func WrapupMargin(task Budget) Budget {
	m := func(capacity, floor int64) int64 {
		if capacity == Unlimited {
			return 0
		}
		return max(capacity*BudgetMarginPercent/100, floor)
	}
	return Budget{m(task.Tokens, BudgetMarginMinTokens), m(task.Turns, BudgetMarginMinTurns)}
}

func addUsage(s Spend, u llm.Usage) Spend {
	return Spend{s.Tokens + int64(u.InputTokens+u.OutputTokens), s.Turns + 1}
}

// BudgetLedger meters one task. Spend is restored from llm_usage when the
// ledger is created, including after a restart, and kept in sync from the same
// ledger as calls land. Per-worker averages are not restored (llm_usage rows do
// not mark where one worker run ends and the next begins).
type BudgetLedger struct {
	task, intent Budget
	mu           sync.Mutex
	spent        Spend // planner rounds + worker runs
	workerRuns   int64
	workerSpent  Spend
	plannerRuns  int64
	plannerSpent Spend
	wrapup       bool // the forced wrap-up has started
	watchers     map[chan struct{}]struct{}
}

// NewBudgetLedger returns nil when no budget is set: callers then change nothing.
func NewBudgetLedger(task, intent Budget) *BudgetLedger {
	if task == NewBudget(0, 0) && intent == NewBudget(0, 0) {
		return nil
	}
	return &BudgetLedger{task: task, intent: intent}
}

// RestoreSpend adds usage that was already recorded before this ledger existed.
// A nil ledger (no budget configured) is a no-op.
func (l *BudgetLedger) RestoreSpend(spent Spend) {
	if l == nil || (spent.Tokens == 0 && spent.Turns == 0) {
		return
	}
	l.mu.Lock()
	l.spent.Tokens += spent.Tokens
	l.spent.Turns += spent.Turns
	l.mu.Unlock()
}

// SyncSpent raises the total to an absolute value read from the llm_usage
// ledger. It never lowers it, so concurrent readers cannot make usage go
// backwards; a nil ledger is a no-op.
func (l *BudgetLedger) SyncSpent(total Spend) {
	if l == nil {
		return
	}
	l.mu.Lock()
	changed := total.Tokens > l.spent.Tokens || total.Turns > l.spent.Turns
	l.spent.Tokens = max(l.spent.Tokens, total.Tokens)
	l.spent.Turns = max(l.spent.Turns, total.Turns)
	if changed {
		l.notifyLocked()
	}
	l.mu.Unlock()
}

// Watch returns a notification channel signaled whenever spend increases on
// this ledger, plus an unsubscribe function.
func (l *BudgetLedger) Watch() (<-chan struct{}, func()) {
	if l == nil {
		return make(chan struct{}), func() {}
	}
	ch := make(chan struct{}, 1)
	l.mu.Lock()
	if l.watchers == nil {
		l.watchers = make(map[chan struct{}]struct{})
	}
	l.watchers[ch] = struct{}{}
	l.mu.Unlock()
	return ch, func() {
		l.mu.Lock()
		delete(l.watchers, ch)
		l.mu.Unlock()
	}
}

func (l *BudgetLedger) notifyLocked() {
	for ch := range l.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Record meters one task-level call (the planner's own rounds).
func (l *BudgetLedger) Record(u llm.Usage) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.spent = addUsage(l.spent, u)
	l.notifyLocked()
}

// BudgetState is one decision snapshot of the task level.
type BudgetState struct {
	Task, Remaining, Margin Budget
	Spent, Estimate         Spend
	PlannerEstimate         Spend // estimated cost of one normal planner round
	AtMargin                bool  // remaining is at or under the wrap-up reserve
	Dispatch                bool  // a new worker may start
	Plan                    bool  // a new normal planner round may start
	HardExhausted           bool  // lifetime spend exceeded task budget + wrap-up reserve
}

// State reports the remaining budget and whether a worker or planner round may
// start: not once the wrap-up started or the reserve is reached, and not when
// the remaining budget is below the estimated cost (the average of this task's
// finished worker/planner runs, else the defaults; worker estimate never above
// the intent cap). HardExhausted is the lifetime circuit breaker once total
// spend has consumed both the task budget and the wrap-up reserve.
func (l *BudgetLedger) State() BudgetState {
	if l == nil {
		return BudgetState{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	rem, m := l.task.Remaining(l.spent), WrapupMargin(l.task)
	est := Spend{DefaultWorkerEstimateTokens, DefaultWorkerEstimateTurns}
	if l.workerRuns > 0 {
		est = Spend{l.workerSpent.Tokens / l.workerRuns, l.workerSpent.Turns / l.workerRuns}
	}
	est = Spend{min(est.Tokens, l.intent.Tokens), min(est.Turns, l.intent.Turns)}
	pEst := Spend{DefaultPlannerEstimateTokens, DefaultPlannerEstimateTurns}
	if l.plannerRuns > 0 {
		pEst = Spend{l.plannerSpent.Tokens / l.plannerRuns, l.plannerSpent.Turns / l.plannerRuns}
	}
	at := (rem.Tokens != Unlimited && rem.Tokens <= m.Tokens) || (rem.Turns != Unlimited && rem.Turns <= m.Turns)
	dispatch := !l.wrapup && !at && rem.Tokens >= est.Tokens && rem.Turns >= est.Turns
	avail := Budget{left(rem.Tokens, m.Tokens), left(rem.Turns, m.Turns)}
	canPlan := dispatch && avail.Tokens >= pEst.Tokens && avail.Turns >= pEst.Turns
	if canPlan && (l.plannerRuns > 0 || l.spent.Tokens > 0 || l.spent.Turns > 0) {
		canPlan = (rem.Tokens == Unlimited || (rem.Tokens >= est.Tokens && rem.Tokens-est.Tokens >= pEst.Tokens)) &&
			(rem.Turns == Unlimited || (rem.Turns >= est.Turns && rem.Turns-est.Turns >= pEst.Turns))
	}
	hardExhausted := (l.task.Tokens != Unlimited && l.spent.Tokens >= l.task.Tokens && l.spent.Tokens-l.task.Tokens >= m.Tokens) ||
		(l.task.Turns != Unlimited && l.spent.Turns >= l.task.Turns && l.spent.Turns-l.task.Turns >= m.Turns)
	return BudgetState{
		Task:            l.task,
		Remaining:       rem,
		Margin:          m,
		Spent:           l.spent,
		Estimate:        est,
		PlannerEstimate: pEst,
		AtMargin:        at,
		Dispatch:        dispatch,
		Plan:            canPlan,
		HardExhausted:   hardExhausted,
	}
}

// Line is the one-line remaining budget shown to the planner and logged.
func (s BudgetState) Line() string {
	of := func(rem, capacity int64) string {
		if capacity == Unlimited {
			return "unlimited"
		}
		return fmt.Sprintf("%d of %d", rem, capacity)
	}
	return fmt.Sprintf("[Task budget] remaining: tokens %s, turns %s (wrap-up reserve: %d tokens, %d turns)",
		of(s.Remaining.Tokens, s.Task.Tokens), of(s.Remaining.Turns, s.Task.Turns), s.Margin.Tokens, s.Margin.Turns)
}

// IntentMeter meters one worker run against min(intent budget, task remaining
// above the reserve).
type IntentMeter struct {
	l     *BudgetLedger
	spent Spend // guarded by l.mu
}

// StartIntent opens the meter of one worker run.
func (l *BudgetLedger) StartIntent() *IntentMeter { return &IntentMeter{l: l} }

// Record meters one worker call into the intent and the task.
func (m *IntentMeter) Record(u llm.Usage) {
	if m == nil || m.l == nil {
		return
	}
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	m.spent, m.l.spent = addUsage(m.spent, u), addUsage(m.l.spent, u)
	m.l.notifyLocked()
}

// SetSpent raises the run's spend to an absolute value (the engine syncs it from
// llm_usage rows written after the run started). Never lowers it.
func (m *IntentMeter) SetSpent(s Spend) {
	if m == nil || m.l == nil {
		return
	}
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	m.spent.Tokens = max(m.spent.Tokens, s.Tokens)
	m.spent.Turns = max(m.spent.Turns, s.Turns)
}

// Spent returns what this run has consumed.
func (m *IntentMeter) Spent() Spend {
	if m == nil || m.l == nil {
		return Spend{}
	}
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	return m.spent
}

// Remaining is the run's effective remaining budget; zero once the wrap-up started.
func (m *IntentMeter) Remaining() Budget {
	if m == nil || m.l == nil {
		return NewBudget(0, 0)
	}
	l := m.l
	l.mu.Lock()
	defer l.mu.Unlock()
	parent := Budget{}
	if !l.wrapup {
		rem, res := l.task.Remaining(l.spent), WrapupMargin(l.task)
		parent = Budget{left(rem.Tokens, res.Tokens), left(rem.Turns, res.Turns)}
	}
	return EffectiveBudget(l.intent.Remaining(m.spent), parent)
}

// Exhausted reports whether the run has no budget left in some dimension.
func (m *IntentMeter) Exhausted() bool {
	if m == nil || m.l == nil {
		return false
	}
	r := m.Remaining()
	return r.Tokens == 0 || r.Turns == 0
}

// Finish folds the run into the task's per-worker average.
func (m *IntentMeter) Finish() {
	if m == nil || m.l == nil {
		return
	}
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	m.l.workerRuns++
	m.l.workerSpent = Spend{m.l.workerSpent.Tokens + m.spent.Tokens, m.l.workerSpent.Turns + m.spent.Turns}
}

// PlannerMeter meters one planner round against the task's remaining budget.
type PlannerMeter struct {
	l        *BudgetLedger
	wrapup   bool
	spent    Spend // guarded by l.mu
	finished bool  // guarded by l.mu
}

// StartPlannerRound opens the meter for one planner round.
func (l *BudgetLedger) StartPlannerRound(wrapup bool) *PlannerMeter {
	if l == nil {
		return nil
	}
	return &PlannerMeter{l: l, wrapup: wrapup}
}

// Record meters one planner LLM call into this round and the task ledger.
func (m *PlannerMeter) Record(u llm.Usage) {
	if m == nil || m.l == nil {
		return
	}
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	m.spent, m.l.spent = addUsage(m.spent, u), addUsage(m.l.spent, u)
	m.l.notifyLocked()
}

// Remaining is this planner round's effective remaining budget. Normal rounds
// drop to zero once the wrap-up reserve is reached or forced wrap-up begins.
func (m *PlannerMeter) Remaining() Budget {
	if m == nil || m.l == nil {
		return NewBudget(0, 0)
	}
	l := m.l
	l.mu.Lock()
	defer l.mu.Unlock()
	rem, res := l.task.Remaining(l.spent), WrapupMargin(l.task)
	if m.wrapup {
		tokens := rem.Tokens
		if res.Tokens > 0 && tokens != Unlimited {
			tokens = min(tokens, res.Tokens)
		}
		turns := rem.Turns
		if res.Turns > 0 && turns != Unlimited {
			turns = min(turns, res.Turns)
		}
		return Budget{tokens, turns}
	}
	if l.wrapup {
		return Budget{}
	}
	return Budget{left(rem.Tokens, res.Tokens), left(rem.Turns, res.Turns)}
}

// Exhausted reports whether this planner round has no budget left in some dimension.
func (m *PlannerMeter) Exhausted() bool {
	if m == nil || m.l == nil {
		return false
	}
	r := m.Remaining()
	return r.Tokens == 0 || r.Turns == 0
}

// HardExhausted reports whether lifetime task spend has exceeded the configured
// task budget plus its wrap-up reserve (circuit breaker).
func (m *PlannerMeter) HardExhausted() bool {
	if m == nil || m.l == nil {
		return false
	}
	return m.l.State().HardExhausted
}

// Finish folds a normal planner round into the task's per-round average.
// Idempotent; wrap-up rounds are excluded so they do not skew normal estimates.
func (m *PlannerMeter) Finish() {
	if m == nil || m.l == nil {
		return
	}
	m.l.mu.Lock()
	defer m.l.mu.Unlock()
	if m.finished || m.wrapup || (m.spent.Tokens == 0 && m.spent.Turns == 0) {
		m.finished = true
		return
	}
	m.finished = true
	m.l.plannerRuns++
	m.l.plannerSpent = Spend{m.l.plannerSpent.Tokens + m.spent.Tokens, m.l.plannerSpent.Turns + m.spent.Turns}
}

// BudgetWrapupBlocks reports whether a worker tool is refused once its budget is
// exhausted: all but the write-back tools, so the run records facts and stops.
func BudgetWrapupBlocks(tool string) bool {
	return tool != "record_fact" && tool != "insert_assets" && tool != "report_finding" && tool != "update_finding_report" && tool != "record_coverage"
}

// PlannerBudgetExhaustedBlocks reports whether a planner tool is refused once
// the round's budget is exhausted: only final goal judgment and finding
// write-back remain allowed.
func PlannerBudgetExhaustedBlocks(tool string) bool {
	return tool != "prove_goal" && tool != "goal_met" && tool != "report_finding" && tool != "update_finding_report"
}

// WorkerBudgetWrapup is returned in place of a refused tool call.
const WorkerBudgetWrapup = "[Budget reached] This intent's token/turn budget is used up; the tool call was not executed. Do not run any more commands or probes. Write back what you identified but have not persisted yet (insert_assets, record_fact, report_finding), then, in a single standalone sentence of plain text, summarize what you did and your key conclusions."

// PlannerBudgetWrapup is returned in place of a refused planner tool call when
// the task budget is exhausted.
const PlannerBudgetWrapup = "[Budget reached] This task's token/turn budget is used up; the tool call was not executed. Do not dispatch new intents, add goals, or run probes. Only call prove_goal or report_finding/update_finding_report if already proven by existing evidence, then finish with a single standalone sentence summarizing where the task stands."

const plannerBudgetWrapup = "**The task's token/turn budget is exhausted and the task is about to end** (a normal end, not an error). Based on the current facts and findings, make the final goal judgment: call prove_goal for goals proven met by evidence. **Do not generate any new intents** (they will not be executed). Then, in a single standalone sentence of plain text, summarize where the task stands."

// BudgetRound carries one planner round's budget on ctx (zero = no budget).
type BudgetRound struct {
	Line   string        // one-line remaining budget for the planner context
	WrapUp bool          // the forced wrap-up round
	Meter  *PlannerMeter // live per-round meter (nil when no budget is configured)
}

type budgetRoundKey struct{}
type intentMeterKey struct{}

// WithBudgetRound attaches a planner round's budget to ctx.
func WithBudgetRound(ctx context.Context, r BudgetRound) context.Context {
	return context.WithValue(ctx, budgetRoundKey{}, r)
}

func budgetRoundFrom(ctx context.Context) BudgetRound {
	r, _ := ctx.Value(budgetRoundKey{}).(BudgetRound)
	return r
}

// WithIntentMeter attaches a worker run's meter to ctx (turn clamp).
func WithIntentMeter(ctx context.Context, m *IntentMeter) context.Context {
	return context.WithValue(ctx, intentMeterKey{}, m)
}

// IntentMeterFrom returns the worker run's meter attached by the engine, or nil.
func IntentMeterFrom(ctx context.Context) *IntentMeter {
	if ctx == nil {
		return nil
	}
	m, _ := ctx.Value(intentMeterKey{}).(*IntentMeter)
	return m
}

// plannerBudgetBlock is the code-owned budget text appended to the planner's
// situational block (same pattern as the endgame words); empty without a budget.
func plannerBudgetBlock(ctx context.Context) string {
	r := budgetRoundFrom(ctx)
	s := ""
	if r.Line != "" {
		s += "\n\n" + r.Line
	}
	if r.WrapUp {
		s += "\n\n[Task budget wrap-up (special instruction for this round, overriding the normal planning flow above)]: " + plannerBudgetWrapup
	}
	return s
}

// plannerBudgetHooks enforces planner round budget rules in PreToolUse.
type plannerBudgetHooks struct {
	inner  harness.HookRunner
	meter  *PlannerMeter
	wrapup bool
}

// WrapPlannerBudgetHooks wraps a planner's guard hooks with the round's budget
// gate. It returns hooks unchanged when no budget is configured.
func WrapPlannerBudgetHooks(hooks harness.HookRunner, r BudgetRound) harness.HookRunner {
	if r.Meter == nil && !r.WrapUp {
		return hooks
	}
	return plannerBudgetHooks{inner: hooks, meter: r.Meter, wrapup: r.WrapUp}
}

func (h plannerBudgetHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.meter != nil && PlannerBudgetExhaustedBlocks(name) && h.meter.Exhausted() {
		return true, PlannerBudgetWrapup, nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h plannerBudgetHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h plannerBudgetHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

// workerBudgetHooks exits early once p.meter reported the intent ceiling, while
// the write-back tools keep working so the run can persist what it found.
type workerBudgetHooks struct {
	inner harness.HookRunner
	meter *IntentMeter
}

// WrapWorkerBudgetHooks wraps a worker's hooks with the intent budget gate. It
// returns hooks unchanged when no budget is configured.
func WrapWorkerBudgetHooks(hooks harness.HookRunner, m *IntentMeter) harness.HookRunner {
	if m == nil {
		return hooks
	}
	return workerBudgetHooks{inner: hooks, meter: m}
}

func (h workerBudgetHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if BudgetWrapupBlocks(name) && h.meter.Exhausted() {
		return true, WorkerBudgetWrapup, nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h workerBudgetHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

func (h workerBudgetHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

// turnCap is the planner's MaxTurns for this round: its own, clamped by the
// round's remaining turn budget.
func (p *Planner) turnCap(ctx context.Context) int {
	r := budgetRoundFrom(ctx)
	if r.Meter == nil {
		return p.maxTurns
	}
	rem := r.Meter.Remaining()
	if rem.Turns == Unlimited {
		return p.maxTurns
	}
	if c := int(max(rem.Turns, 1)); p.maxTurns <= 0 || c < p.maxTurns {
		return c
	}
	return p.maxTurns
}

// turnCap is the worker's MaxTurns for this run: its own, clamped by the
// intent's effective remaining turns (never 0, which harness reads as unlimited).
func (w *Worker) turnCap(ctx context.Context) int {
	m := IntentMeterFrom(ctx)
	if m == nil {
		return w.maxTurns
	}
	rem := m.Remaining().Turns
	if rem == Unlimited {
		return w.maxTurns
	}
	if c := int(max(rem, 1)); w.maxTurns <= 0 || c < w.maxTurns {
		return c
	}
	return w.maxTurns
}
