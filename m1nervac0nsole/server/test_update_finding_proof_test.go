package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/agent"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// update_finding_report advertises evidence_quotes/poe_level, so it must store
// them; a later plain report edit must not wipe that declaration.
func TestUpdateFindingReportStoresProofOnlyWhenSent(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("proof owner", "http://proof.test/", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, taskID)
		m.pg.DeleteTask(taskID)
	})
	finding, err := task.Store.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: taskID, ExplorationID: task.ExpID, Worker: "test",
		VulnClass: "TEST", Name: "proof report", Severity: "low", Summary: "s",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: taskID})
	stored := func() (string, int) {
		var quotes string
		var poe int
		if err := m.pg.QueryRow(`SELECT evidence_quotes::text, poe_level FROM findings WHERE node_id=$1`, finding.NodeID).Scan(&quotes, &poe); err != nil {
			t.Fatal(err)
		}
		return quotes, poe
	}

	in := json.RawMessage(fmt.Sprintf(`{"finding_id":%d,"report":"r1","evidence_quotes":["admin_password=hunter22"],"poe_level":3}`, finding.NodeID))
	if res, err := s.toolUpdateFindingReport().Call(ctx, in, nil); err != nil || !strings.Contains(res.Flatten(), "report updated") {
		t.Fatalf("report with proof: %v %v", res, err)
	}
	if quotes, poe := stored(); !strings.Contains(quotes, "admin_password=hunter22") || poe != 3 {
		t.Fatalf("proof not stored: quotes=%s poe=%d", quotes, poe)
	}

	in = json.RawMessage(fmt.Sprintf(`{"finding_id":%d,"report":"r2"}`, finding.NodeID))
	if res, err := s.toolUpdateFindingReport().Call(ctx, in, nil); err != nil || !strings.Contains(res.Flatten(), "report updated") {
		t.Fatalf("plain report edit: %v %v", res, err)
	}
	if quotes, poe := stored(); !strings.Contains(quotes, "admin_password=hunter22") || poe != 3 {
		t.Fatalf("plain edit wiped the proof: quotes=%s poe=%d", quotes, poe)
	}

	in = json.RawMessage(fmt.Sprintf(`{"finding_id":%d,"report":"r3","poe_level":9}`, finding.NodeID))
	if res, _ := s.toolUpdateFindingReport().Call(ctx, in, nil); !strings.Contains(res.Flatten(), "poe_level") {
		t.Fatalf("out-of-range poe accepted: %v", res.Flatten())
	}
}
