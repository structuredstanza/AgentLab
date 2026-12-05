package db

import (
	"testing"
)

// A queued activity survives a process restart and is replayed exactly once,
// with its detail intact and the outbox row removed.
func TestActivityOutboxReplaysAfterRestart(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	expID, err := d.CreateExploration("outbox replay", "replay queued activity")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })

	store := d.Exploration(expID)
	if err := store.EnqueueActivity(Activity{Worker: "worker", Kind: "tool_use", Tool: "Bash", Summary: "queued step", Detail: "full detail"}, "fk_violation"); err != nil {
		t.Fatal(err)
	}
	var before int
	if err := d.QueryRow(`SELECT COUNT(*) FROM activity WHERE exploration_id=$1`, expID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != 0 {
		t.Fatalf("activity rows before replay = %d, want 0", before)
	}

	// Simulated restart: a fresh handle has no per-store state; only the table
	// carries the queued row.
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	n, err := d2.FlushAllActivityOutboxes()
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("replayed %d rows, want 1", n)
	}
	var summary, detail, worker, tool string
	if err := d.QueryRow(`SELECT COALESCE(summary,''), COALESCE(detail,''), COALESCE(worker,''), COALESCE(tool,'') FROM activity WHERE exploration_id=$1`, expID).
		Scan(&summary, &detail, &worker, &tool); err != nil {
		t.Fatal(err)
	}
	if summary != "queued step" || detail != "full detail" || worker != "worker" || tool != "Bash" {
		t.Fatalf("replayed activity = %q/%q/%q/%q", summary, detail, worker, tool)
	}
	var queued int
	if err := d.QueryRow(`SELECT COUNT(*) FROM activity_outbox WHERE exploration_id=$1`, expID).Scan(&queued); err != nil {
		t.Fatal(err)
	}
	if queued != 0 {
		t.Fatalf("outbox rows after replay = %d, want 0", queued)
	}

	// A second flush is a no-op: the row was inserted exactly once.
	if n, err := d2.FlushAllActivityOutboxes(); err != nil || n != 0 {
		t.Fatalf("second flush = %d, %v; want 0, nil", n, err)
	}
	var rows int
	if err := d.QueryRow(`SELECT COUNT(*) FROM activity WHERE exploration_id=$1`, expID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("activity rows after double replay = %d, want 1", rows)
	}
}
