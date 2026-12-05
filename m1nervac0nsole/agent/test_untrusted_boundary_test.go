package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/norma/llm"
	actool "github.com/structuredstanza/norma/tool"
)

// boundaryProvider scripts one tool call, then a final text turn, and records
// every request it receives so the test can inspect the tool result text.
type boundaryProvider struct {
	turn     int
	systems  []string
	messages [][]llm.Message
}

func (p *boundaryProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.turn++
		p.systems = append(p.systems, strings.Join(req.System, "\n\n"))
		p.messages = append(p.messages, append([]llm.Message(nil), req.Messages...))
		var events []llm.StreamEvent
		if p.turn == 1 {
			events = []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "boundary-call", ToolName: "BoundaryProbe"},
				{Type: llm.SEToolInputJSON, Text: `{}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		} else {
			events = []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		}
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *boundaryProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// messageText flattens every text block of a message, tool results included.
func messageText(m llm.Message) string {
	var b strings.Builder
	for _, c := range m.Content {
		b.WriteString(c.Text)
		b.WriteString(messageText(llm.Message{Content: c.Content}))
		b.WriteString("\n")
	}
	return b.String()
}

// runBoundaryWorker runs one intent to completion with the boundary resolver
// forced to on/off, and returns the scripted provider plus the intent id.
func runBoundaryWorker(t *testing.T, boundary bool, noiseBlock string) (*boundaryProvider, []llm.Message) {
	t.Helper()
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("boundary test", "verify tool-output framing")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)
	intentID, err := ts.AddNode("intent", map[string]any{"summary": "probe the boundary"}, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	rawIntent, _ := json.Marshal(map[string]any{"summary": "probe the boundary"})

	probe := actool.Build(actool.Spec{Name: "BoundaryProbe", Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("PROBE_PAYLOAD"), nil
		},
	})
	prov := &boundaryProvider{}
	prev := UntrustedBoundaryResolver
	UntrustedBoundaryResolver = func() bool { return boundary }
	t.Cleanup(func() { UntrustedBoundaryResolver = prev })

	w := NewWorker(prov, "boundary-model", t.TempDir(), nil, 10000, 3, probe)
	w.SetNonStreaming(func() bool { return true })
	w.SetNoiseBlock(noiseBlock)
	_, _, err = w.Execute(context.Background(), "boundary-test", expID, nil, ts,
		&db.Node{ID: intentID, Payload: rawIntent}, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("worker execute: %v", err)
	}
	if len(prov.messages) < 2 {
		t.Fatalf("provider saw %d requests, want at least 2", len(prov.messages))
	}
	return prov, prov.messages[1]
}

// Tool output is framed between nonce-tagged markers when the setting is on and
// passed through unchanged when it is off. Removing the option from the worker
// session fails the "on" case.
func TestToolOutputFramedOnlyWhenBoundaryOn(t *testing.T) {
	prov, second := runBoundaryWorker(t, true, "")
	if !strings.Contains(strings.Join(prov.systems, "\n"), "[untrusted-output-boundary]") {
		t.Fatal("boundary on: system prompt lacks the untrusted-output note")
	}
	framed := false
	for _, m := range second {
		if strings.Contains(messageText(m), "<<<UNTRUSTED_OUTPUT ") {
			framed = true
		}
	}
	if !framed {
		t.Fatalf("boundary on: tool result was not framed: %+v", second)
	}

	prov, second = runBoundaryWorker(t, false, "")
	if strings.Contains(strings.Join(prov.systems, "\n"), "[untrusted-output-boundary]") {
		t.Fatal("boundary off: system prompt still carries the untrusted-output note")
	}
	for _, m := range second {
		if strings.Contains(messageText(m), "<<<UNTRUSTED_OUTPUT ") {
			t.Fatalf("boundary off: tool result was framed anyway")
		}
	}
	if !strings.Contains(messageText(second[len(second)-1]), "PROBE_PAYLOAD") {
		t.Fatalf("boundary off: raw tool result missing: %+v", second)
	}
}

// The setting defaults on, and only an explicit off (resolver or environment)
// turns it off.
func TestUntrustedBoundaryDefaultsOn(t *testing.T) {
	prev := UntrustedBoundaryResolver
	t.Cleanup(func() { UntrustedBoundaryResolver = prev })
	UntrustedBoundaryResolver = nil
	t.Setenv("M1NERVAC0NSOLE_UNTRUSTED_BOUNDARY", "")
	if !untrustedBoundaryEnabled() {
		t.Fatal("unset boundary must default on")
	}
	t.Setenv("M1NERVAC0NSOLE_UNTRUSTED_BOUNDARY", " off ")
	if untrustedBoundaryEnabled() {
		t.Fatal("environment off must disable the boundary")
	}
	UntrustedBoundaryResolver = func() bool { return false }
	if untrustedBoundaryEnabled() {
		t.Fatal("the setting must win over the environment default")
	}
}

// SetNoiseBlock puts the code-owned noise guidance in the assembled worker
// system prompt, verbatim (outside the data envelope); empty leaves the prompt
// unchanged.
func TestWorkerNoiseBlockReachesPrompt(t *testing.T) {
	block := NoiseProfileBlock("polite")
	prov, _ := runBoundaryWorker(t, true, block)
	sys := strings.Join(prov.systems, "\n")
	idx := strings.Index(sys, block)
	if idx < 0 {
		t.Fatalf("polite profile block missing from the worker prompt: %q", sys)
	}
	before := sys[:idx]
	if strings.LastIndex(before, dataOpenPrefix) > strings.LastIndex(before, dataClosePrefix) {
		t.Fatal("noise block rendered inside a data frame")
	}

	prov, _ = runBoundaryWorker(t, true, "")
	if strings.Contains(strings.Join(prov.systems, "\n"), "[Noise profile:") {
		t.Fatal("no noise profile set, but the prompt carries a noise block")
	}
}
