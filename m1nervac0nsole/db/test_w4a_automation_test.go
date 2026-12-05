package db

import (
	"strings"
	"testing"
)

// Derived priority must lift an intent anchored to a confirmed finding above a
// recon intent the model ranked higher, while intent_priority_mode=model keeps
// the model's order and the stored priority is never rewritten.
func TestFrontierDerivedPriorityRanksProvenDirectionFirst(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("w4a derived priority", "rank the frontier")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.SetSetting(SettingIntentPriorityMode, "model")
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM assets WHERE domain LIKE 'w4a-prio-%'`)
	})
	es := d.Exploration(expID)

	asset := func(name string) int64 {
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type, domain) VALUES('subdomain',$1) RETURNING id`, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	proven := asset("w4a-prio-proven.test")
	recon := asset("w4a-prio-recon.test")

	if _, err := es.AddNode(KindFinding, map[string]any{"summary": "confirmed IDOR"}, 9, "confirmed", "worker", []int64{proven}); err != nil {
		t.Fatal(err)
	}
	anchored, err := es.AddIntent(map[string]any{"summary": "exploit the confirmed IDOR"}, 1, []int64{proven}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	higher, err := es.AddIntent(map[string]any{"summary": "enumerate more endpoints"}, 5, []int64{recon}, "planner")
	if err != nil {
		t.Fatal(err)
	}

	frontier, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(frontier) != 2 || frontier[0].ID != higher {
		t.Fatalf("model mode order = %+v, want the priority-5 recon intent first", frontier)
	}

	if err := d.SetSetting(SettingIntentPriorityMode, "derived"); err != nil {
		t.Fatal(err)
	}
	frontier, err = es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(frontier) != 2 || frontier[0].ID != anchored {
		t.Fatalf("derived mode order = %+v, want the finding-anchored intent first", frontier)
	}
	node, err := es.GetNode(anchored)
	if err != nil || node == nil || node.Priority != 1 {
		t.Fatalf("stored priority = %+v, want the model's 1 untouched", node)
	}
}

// stagnation_close_repeats must reject a new intent in a direction that already
// ended N attempts with nothing produced, and do nothing at 0.
func TestAddIntentStagnationGate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("w4a stagnation gate", "stagnation")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.SetSetting(SettingStagnationCloseRepeats, "0")
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)

	// Off by default: the same direction is accepted.
	if _, err := es.AddIntent(map[string]any{"summary": "re-check the login form"}, 1, nil, "planner"); err != nil {
		t.Fatalf("default mode rejected an intent: %v", err)
	}

	if err := d.SetSetting(SettingStagnationCloseRepeats, "2"); err != nil {
		t.Fatal(err)
	}
	for _, summary := range []string{"re-check the login form", "RE-CHECK the login  form"} {
		id, err := es.AddNode(KindIntent, map[string]any{"summary": summary}, 1, "open", "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := es.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	_, err = es.AddIntent(map[string]any{"summary": "Re-check  the login form"}, 1, nil, "planner")
	if err == nil || !strings.Contains(err.Error(), "stagnation") {
		t.Fatalf("second repeat was accepted (err=%v), want a stagnation rejection", err)
	}

	if err := d.SetSetting(SettingStagnationCloseRepeats, "0"); err != nil {
		t.Fatal(err)
	}
	if _, err := es.AddIntent(map[string]any{"summary": "re-check the login form"}, 1, nil, "planner"); err != nil {
		t.Fatalf("gate rejected at 0: %v", err)
	}
}
