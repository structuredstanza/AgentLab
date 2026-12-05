package server

import (
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// stagnation_close_repeats must close an open intent in a direction that already
// ended N attempts with nothing produced, tell the planner why, and leave other
// directions alone; at 0 it does nothing.
func TestStagnationCloseRepeats(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := newFixtureServer(t, m)
	task, err := m.CreateTask("stagnation close", "stop repeating a dead direction", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.PG().SetSetting(db.SettingStagnationCloseRepeats, "0")
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	})
	add := func(summary, state string) int64 {
		id, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": summary}, 3, "open", "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		if state != "open" {
			if err := task.Store.SetIntentState(id, state); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	add("re-check the login form", "done")
	add("RE-CHECK the login  form", "done")
	stalled := add("re-check the login form", "open")
	other := add("fingerprint the CDN edge", "open")

	// Off by default: nothing closes.
	s.engine.notifyStagnation(task)
	if node, _ := task.Store.GetNode(stalled); node == nil || node.State != "open" {
		t.Fatalf("intent state at 0 = %+v, want open", node)
	}

	if err := m.PG().SetSetting(db.SettingStagnationCloseRepeats, "2"); err != nil {
		t.Fatal(err)
	}
	s.engine.notifyStagnation(task)
	node, err := task.Store.GetNode(stalled)
	if err != nil || node == nil {
		t.Fatalf("reload stalled intent: node=%v err=%v", node, err)
	}
	if node.State != "stopped" || !strings.Contains(node.BlockedReason, "stagnation") {
		t.Fatalf("stalled intent = %q reason %q, want stopped with a stagnation reason", node.State, node.BlockedReason)
	}
	if node, _ := task.Store.GetNode(other); node == nil || node.State != "open" {
		t.Fatalf("unrelated direction state = %+v, want open", node)
	}
	triggers := task.drainTriggers()
	explained := false
	for _, tr := range triggers {
		if tr.Kind == "stagnation" && tr.Count == 2 {
			explained = true
			break
		}
	}
	if !explained {
		t.Fatalf("planner triggers = %+v, want one stagnation trigger with 2 repeats", triggers)
	}
}
