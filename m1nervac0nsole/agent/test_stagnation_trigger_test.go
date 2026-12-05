package agent

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// A stagnation trigger must reach the planner as an actionable directive, not a
// passive note: it names the direction and the repeat count.
func TestRenderTriggersStagnationDirective(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("stagnation trigger", "stop repeating a dead direction")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)

	got := renderTriggers(ts, []TriggerEvent{{Kind: "stagnation", Detail: "re-check the login form", Count: 3}}, newDataEnvelope())
	for _, want := range []string{"re-check the login form", "3 times", "materially different direction"} {
		if !strings.Contains(got, want) {
			t.Fatalf("stagnation trigger missing %q: %s", want, got)
		}
	}
}

// StagnationDirections is the engine-visible form of graph_overview's warning:
// three dispatches of one direction with no finding since the first are stale;
// a finding newer than the first attempt clears it.
func TestStagnationDirectionsDetectsRepeatedDirection(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration(fmt.Sprintf("stagnation %d", time.Now().UnixNano()), "detect a dead direction")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)

	for i := range 3 {
		id, err := ts.AddIntent(map[string]any{"summary": fmt.Sprintf("probe /login attempt %d", i)}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := ts.SetNodeState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	got := StagnationDirections(ts)
	if len(got) != 1 || got[0]["repeats"] != 3 {
		t.Fatalf("stagnation directions = %#v, want one direction with 3 repeats", got)
	}

	if _, err := ts.AddNode(db.KindFinding, map[string]any{"summary": "login form is not injectable"}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if got := StagnationDirections(ts); len(got) != 0 {
		t.Fatalf("stagnation after a finding = %#v, want none", got)
	}
}
