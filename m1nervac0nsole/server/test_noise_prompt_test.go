package server

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/norma/llm"
)

// runNoiseWorker wires a task's worker through wireTaskLessons with the given
// noise_profile setting and returns the assembled worker system prompt.
func runNoiseWorker(t *testing.T, m *Manager, s *Server, task *Task, setting string) string {
	t.Helper()
	if err := m.PG().SetSetting(settingNoiseProfile, setting); err != nil {
		t.Fatal(err)
	}
	var system string
	prov := retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if system == "" {
			system = strings.Join(req.System, "\n\n")
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
	}}
	wk := agent.NewWorker(prov, "noise-test", m.dir, nil, 10000, 1)
	wk.SetNonStreaming(func() bool { return true })
	pl := agent.NewPlanner(nil, "noise-test", m.dir, nil, 0, 1)
	// The call site under test: it must set the noise block regardless of the
	// lesson and memory injection modes.
	s.wireTaskLessons(task, wk, pl)

	payload, _ := json.Marshal(map[string]any{"summary": "noise prompt"})
	intentID, err := task.Store.AddNode("intent", map[string]any{"summary": "noise prompt"}, 0, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := wk.Execute(t.Context(), "noise-test", taskID, nil, task.Store, &db.Node{ID: intentID, Payload: payload}, nil, nil, nil, nil); err != nil {
		t.Fatalf("worker execute: %v", err)
	}
	if system == "" {
		t.Fatal("worker made no model request")
	}
	return system
}

// The operator's noise profile reaches the worker prompt through the task
// wiring; with the profile off the prompt carries no noise block.
func TestNoiseProfileReachesWorkerPrompt(t *testing.T) {
	m, s, task := newHintTestServer(t)
	prev, had, err := m.PG().GetSetting(settingNoiseProfile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = m.PG().SetSetting(settingNoiseProfile, prev)
			return
		}
		_, _ = m.PG().Exec(`DELETE FROM settings WHERE key=$1`, settingNoiseProfile)
	})

	if sys := runNoiseWorker(t, m, s, task, "polite"); !strings.Contains(sys, "[Noise profile: polite") {
		t.Fatalf("polite profile missing from the assembled worker prompt: %q", sys)
	}
	if sys := runNoiseWorker(t, m, s, task, "off"); strings.Contains(sys, "[Noise profile:") {
		t.Fatalf("noise block present with the profile off: %q", sys)
	}
}
