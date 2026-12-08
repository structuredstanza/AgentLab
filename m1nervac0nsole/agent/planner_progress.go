package agent

import (
	"context"
	"errors"
	"iter"

	"github.com/structuredstanza/norma/llm"
)

// planningProvider enforces the task budget's lifetime hard ceiling before the
// planner sends another request: once the task budget and its wrap-up reserve
// are both consumed, the call fails with ErrTaskBudgetExhausted instead of
// spending more, and Plan returns without retrying (the engine then ends the
// task normally). When no meter is attached the provider passes calls through
// untouched.
type planningProvider struct {
	llm.Provider
	budget *PlannerMeter
}

// WithPlanningBudget wraps a planner provider with the round's budget circuit
// breaker. A nil meter returns the provider unchanged.
func WithPlanningBudget(p llm.Provider, meter *PlannerMeter) llm.Provider {
	if p == nil || meter == nil {
		return p
	}
	return &planningProvider{Provider: p, budget: meter}
}

// ErrTaskBudgetExhausted is returned by the planner provider once the task's
// lifetime spend has exceeded its configured budget plus wrap-up reserve.
var ErrTaskBudgetExhausted = errors.New("task run budget exhausted")

func (p *planningProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if p.budget.HardExhausted() {
		return llm.Message{}, "", llm.Usage{}, ErrTaskBudgetExhausted
	}
	msg, stop, u, err := p.Provider.Complete(ctx, req)
	if err == nil || u.InputTokens > 0 || u.OutputTokens > 0 {
		p.budget.Record(u)
	}
	return msg, stop, u, err
}

func (p *planningProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.budget.HardExhausted() {
			yield(llm.StreamEvent{}, ErrTaskBudgetExhausted)
			return
		}
		var u llm.Usage
		sawUsage := false
		defer func() {
			if sawUsage {
				p.budget.Record(u)
			}
		}()
		for ev, err := range p.Provider.Stream(ctx, req) {
			if err == nil && (ev.Usage.InputTokens > 0 || ev.Usage.OutputTokens > 0 || ev.Usage.CacheReadTokens > 0 || ev.Usage.CacheWriteTokens > 0) {
				u.MergeEcho(ev.Usage)
				sawUsage = true
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}

type intentProvider struct {
	llm.Provider
	meter *IntentMeter
}

// WithIntentBudget wraps a worker provider so each completed/streamed call
// updates the in-memory IntentMeter (and notifies BudgetLedger watchers)
// immediately without waiting for an llm_usage DB poll.
func WithIntentBudget(p llm.Provider, meter *IntentMeter) llm.Provider {
	if p == nil || meter == nil {
		return p
	}
	return &intentProvider{Provider: p, meter: meter}
}

func (p *intentProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, stop, u, err := p.Provider.Complete(ctx, req)
	if err == nil || u.InputTokens > 0 || u.OutputTokens > 0 {
		p.meter.Record(u)
	}
	return msg, stop, u, err
}

func (p *intentProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		var u llm.Usage
		sawUsage := false
		defer func() {
			if sawUsage {
				p.meter.Record(u)
			}
		}()
		for ev, err := range p.Provider.Stream(ctx, req) {
			if err == nil && (ev.Usage.InputTokens > 0 || ev.Usage.OutputTokens > 0 || ev.Usage.CacheReadTokens > 0 || ev.Usage.CacheWriteTokens > 0) {
				u.MergeEcho(ev.Usage)
				sawUsage = true
			}
			if !yield(ev, err) {
				return
			}
		}
	}
}
