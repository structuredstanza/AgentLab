package agent

import (
	"context"
	"iter"
	"testing"

	"github.com/structuredstanza/norma/agentcore"
	"github.com/structuredstanza/norma/llm"
)

// captureRequestProvider captures the first model request a session sends.
type captureRequestProvider struct {
	req llm.CompletionRequest
}

func (p *captureRequestProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.req = req
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *captureRequestProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// Every agent session marks the whole host-owned system prompt as its cacheable
// prefix and gets no background-task tools (they outlive the run's execution
// session).
func TestNewSessionCachesStaticPromptWithoutBackgroundTools(t *testing.T) {
	prov := &captureRequestProvider{}
	opts := agentcore.Options{
		Provider:     prov,
		SystemPrompt: []string{"rules", "engagement context"},
		SessionID:    "session-defaults",
		WorkingDir:   t.TempDir(),
		MaxTurns:     1,
	}
	ctx, session := newSession(context.Background(), opts)
	defer session.Close()
	if _, _, err := captureRunSession(ctx, session, "go", nil); err != nil {
		t.Fatalf("run: %v", err)
	}

	if prov.req.DynamicBoundary != len(opts.SystemPrompt) {
		t.Fatalf("DynamicBoundary=%d, want %d (the whole static prompt)", prov.req.DynamicBoundary, len(opts.SystemPrompt))
	}
	background := map[string]bool{"TaskOutput": true, "TaskStop": true, "TaskList": true, "Monitor": true}
	sawBash := false
	for _, tool := range prov.req.Tools {
		if background[tool.Name] {
			t.Fatalf("background tool %q reached the model", tool.Name)
		}
		if tool.Name == "Bash" {
			sawBash = true
		}
	}
	if !sawBash {
		t.Fatal("the default toolset is missing, so the background-tool check proved nothing")
	}
}
