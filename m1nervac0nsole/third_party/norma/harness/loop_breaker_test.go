package harness

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"testing"

	"github.com/structuredstanza/norma/llm"
	"github.com/structuredstanza/norma/permission"
	"github.com/structuredstanza/norma/tool"
)

func TestFinalizeToolMalformedJSONReturnsExplicitError(t *testing.T) {
	var runs int
	rawTool := tool.Build(tool.Spec{
		Name:     "raw_probe",
		RawInput: true,
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"x": map[string]any{"type": "string"}},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			runs++
			return tool.Text("ok"), nil
		},
	})

	var sawMalformedErr bool
	callIdx := 0
	callModel := func(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		callIdx++
		var evs []llm.StreamEvent
		if callIdx == 1 {
			evs = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "m1", ToolName: "raw_probe"},
				{Type: llm.SEToolInputJSON, Text: `{"x":`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
				{Type: llm.SEMessageStop},
			}
		} else {
			for _, msg := range req.Messages {
				for _, blk := range msg.Content {
					if blk.Type == llm.BlockToolResult && blk.IsError {
						for _, inner := range blk.Content {
							if strings.Contains(inner.Text, "malformed JSON") {
								sawMalformedErr = true
							}
						}
					}
				}
			}
			evs = textTurn("fixed")
		}
		return func(yield func(llm.StreamEvent, error) bool) {
			for _, ev := range evs {
				if !yield(ev, nil) {
					return
				}
			}
		}
	}

	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(rawTool),
		PermissionMode: permission.ModeBypass,
		MaxTurns:       5,
	}
	var term *Terminal
	for ev, err := range RunQueryWithDeps(context.Background(), in, QueryDeps{CallModel: callModel}) {
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if ev.Kind == KindResult {
			term = ev.Terminal
		}
	}
	if runs != 0 {
		t.Fatalf("tool ran %d times on malformed JSON, want 0", runs)
	}
	if !sawMalformedErr {
		t.Fatal("expected explicit malformed JSON tool_result error in second model request")
	}
	if term == nil || term.Reason != ReasonCompleted {
		t.Fatalf("terminal = %+v, want ReasonCompleted", term)
	}
}

func TestToolLoopBreakerNudgesAndAborts(t *testing.T) {
	failTool := tool.Build(tool.Spec{
		Name: "loop_probe",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{"a": map[string]any{"type": "number"}},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			return tool.Text("failed"), errors.New("always fails")
		},
	})

	var sawNudge bool
	callModel := func(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
		for _, msg := range req.Messages {
			for _, blk := range msg.Content {
				if blk.Type == llm.BlockText && strings.Contains(blk.Text, "[harness loop-breaker]") {
					sawNudge = true
				}
			}
		}
		return alwaysModel(toolTurn("c1", "loop_probe", `{"a":1}`))(ctx, req)
	}

	in := QueryInput{
		Messages:       []llm.Message{llm.UserText("go")},
		Tools:          tool.NewRegistry(failTool),
		PermissionMode: permission.ModeBypass,
		MaxTurns:       20,
	}
	var term *Terminal
	for ev, err := range RunQueryWithDeps(context.Background(), in, QueryDeps{CallModel: callModel}) {
		if err != nil {
			t.Fatalf("unexpected iterator err: %v", err)
		}
		if ev.Kind == KindResult {
			term = ev.Terminal
		}
	}
	if !sawNudge {
		t.Fatal("expected loop-breaker nudge message before abort")
	}
	if term == nil || term.Reason != ReasonMaxTurns || term.Err == nil || !strings.Contains(term.Err.Error(), "loop-breaker") {
		t.Fatalf("terminal = %+v, want ReasonMaxTurns with loop-breaker error", term)
	}
}
