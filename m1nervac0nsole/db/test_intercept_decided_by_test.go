package db

import (
	"testing"
)

// The actor whitelist is enforced in Go; there is no SQL CHECK.
func TestValidDecidedBy(t *testing.T) {
	for _, actor := range []string{"human", "human:alice", "rule", "model", "system"} {
		if !ValidDecidedBy(actor) {
			t.Errorf("%q rejected", actor)
		}
	}
	for _, actor := range []string{"", "unknown", "Human", "admin", "human:"} {
		if ValidDecidedBy(actor) {
			t.Errorf("%q accepted", actor)
		}
	}
}

// Every decision path records its actor; legacy callers and legacy rows keep
// the column empty, and the list filter matches the stored actor only.
func TestInterceptDecidedBy(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	scope := "approval-decided-by-w2d"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })
	rule, err := d.CreateInterceptRule("decided-by fixture", "tool_name", "string", "Bash", "deny", "fixture", 1, false, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })

	decided := func(ruleID int64, status, reason string) int64 {
		id, err := d.CreateDecidedIntercept(ruleID, 0, scope, "test", "Bash", []byte(`{"command":"fixture"}`), status, reason)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	asked := func() int64 {
		id, err := d.CreateInterceptPending(0, 0, scope, "test", "Bash", []byte(`{"command":"fixture"}`), "review")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	ruleID := decided(rule.ID, "denied", "fixture")
	modelID := decided(0, "allowed", "[model] fixture")
	humanID := asked()
	legacyID := asked()
	if ok, err := d.ResolveInterceptBy(humanID, "allowed", "allow", "user approved execution", "human:alice"); err != nil || !ok {
		t.Fatalf("human resolve: ok=%t err=%v", ok, err)
	}
	if ok, err := d.ResolveIntercept(legacyID, "denied", "deny", "legacy caller"); err != nil || !ok {
		t.Fatalf("legacy resolve: ok=%t err=%v", ok, err)
	}

	want := map[int64]string{ruleID: DecidedByRule, modelID: DecidedByModel, humanID: "human:alice", legacyID: ""}
	rows, err := d.ListTaskIntercepts(scope)
	if err != nil || len(rows) != len(want) {
		t.Fatalf("list: %d rows err=%v", len(rows), err)
	}
	for _, r := range rows {
		if r.DecidedBy != want[r.ID] {
			t.Fatalf("row %d decided_by=%q, want %q", r.ID, r.DecidedBy, want[r.ID])
		}
	}

	// An invalid actor must leave the request pending and unattributed.
	pendingID := asked()
	if ok, err := d.ResolveInterceptBy(pendingID, "allowed", "allow", "fixture", "admin"); err == nil || ok {
		t.Fatalf("invalid actor resolved the request: ok=%t err=%v", ok, err)
	}
	if p, err := d.GetInterceptPending(pendingID); err != nil || p.Status != "pending" || p.DecidedBy != "" {
		t.Fatalf("pending row changed: %+v err=%v", p, err)
	}
	if err := d.DecideInterceptPending(pendingID, "timeout", "system"); err != nil {
		t.Fatal(err)
	}
	if p, err := d.GetInterceptPending(pendingID); err != nil || p.DecidedBy != DecidedBySystem {
		t.Fatalf("system decision: %+v err=%v", p, err)
	}

	// The filter matches the stored actor only; legacy rows match no actor.
	page, total, err := d.ListTaskInterceptsPage(scope, 1, 20, InterceptApprovalFilter{DecidedBy: DecidedByModel})
	if err != nil || total != 1 || len(page) != 1 || page[0].ID != modelID {
		t.Fatalf("model filter: total=%d rows=%v err=%v", total, page, err)
	}
	if page, total, err := d.ListTaskInterceptsPage(scope, 1, 20, InterceptApprovalFilter{DecidedBy: DecidedByHuman}); err != nil || total != 1 || page[0].ID != humanID {
		t.Fatalf("human filter must match human:<user>: total=%d rows=%v err=%v", total, page, err)
	}
	if _, total, err := d.ListTaskInterceptsPage(scope, 1, 20, InterceptApprovalFilter{DecidedBy: "human:alice"}); err != nil || total != 1 {
		t.Fatalf("exact subject filter: total=%d err=%v", total, err)
	}
}
