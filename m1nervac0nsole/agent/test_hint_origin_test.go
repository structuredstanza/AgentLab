package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// A hint's stored origin decides whether the planner reads it as operator text
// (outside the envelope) or as agent-written data (framed), both in the
// overview every round and in the hint trigger that wakes the planner.
func TestHintOriginDrivesFraming(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("hint origin", "frame non-operator hints only")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ts := d.Exploration(expID)

	addHint := func(worker, text string) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{"text": text})
		if _, isErr := callTool(t, NewToolSet(ts, worker).addHint(), string(payload)); isErr {
			t.Fatalf("add_hint as %s failed", worker)
		}
	}
	const orchText = "pivot to other.example.test"
	const humanText = "focus on the export endpoint"
	addHint("orchestrator", orchText)
	addHint("human", humanText)

	// Trigger without an explicit origin: the stored writer is resolved.
	env := newDataEnvelope()
	got := renderTriggers(ts, []TriggerEvent{{Kind: "hint", Hints: []string{orchText}}}, env)
	inside, outside := splitFrames(t, got, env.nonce)
	if !strings.Contains(inside, orchText) || strings.Contains(outside, orchText) {
		t.Fatalf("orchestrator hint is not inside the frame: %q", got)
	}
	if !strings.Contains(outside, "A cross-task orchestration added a strategic hint") {
		t.Fatalf("orchestrator hint not attributed to its writer: %q", got)
	}
	if strings.Contains(outside, "[operator]") {
		t.Fatalf("orchestrator hint labelled operator: %q", got)
	}

	// A human hint stays operator-labelled and outside the frame.
	envHuman := newDataEnvelope()
	gotHuman := renderTriggers(ts, []TriggerEvent{{Kind: "hint", Hints: []string{humanText}}}, envHuman)
	humanIn, humanOut := splitFrames(t, gotHuman, envHuman.nonce)
	if strings.Contains(humanIn, humanText) {
		t.Fatalf("operator hint was framed: %q", gotHuman)
	}
	if !strings.Contains(humanOut, "[operator] The human (main agent) added a strategic hint: "+humanText) {
		t.Fatalf("operator hint not labelled operator: %q", gotHuman)
	}

	// The overview carries the same stored origin.
	ov := renderGraphOverview(NewToolSet(ts, "planner").graphOverviewData(), env)
	ovIn, ovOut := splitFrames(t, ov, env.nonce)
	if !strings.Contains(ovIn, orchText) || strings.Contains(ovOut, orchText) {
		t.Fatalf("overview did not frame the orchestrator hint: %q", ov)
	}
	if !strings.Contains(ovOut, humanText) {
		t.Fatalf("overview pushed the operator hint inside the envelope: %q", ov)
	}

	// An explicit HintOrigin wins over the store lookup.
	envExplicit := newDataEnvelope()
	explicit := renderTriggers(ts, []TriggerEvent{{Kind: "hint", Hints: []string{"unrecorded hint"}, HintOrigin: "orchestrator"}}, envExplicit)
	if inside, _ := splitFrames(t, explicit, envExplicit.nonce); !strings.Contains(inside, "unrecorded hint") {
		t.Fatalf("explicit HintOrigin was not honoured: %q", explicit)
	}
}
