package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

type fakeCoverage struct {
	*fakeMemory
	gotTaskID int64
	got       []string
}

func (f *fakeCoverage) AddCoverage(_ context.Context, taskID int64, target, technique, outcome, note string) (db.CoverageEntry, error) {
	f.gotTaskID = taskID
	f.got = []string{target, technique, outcome, note}
	return db.CoverageEntry{ID: 9, TaskID: taskID, Target: target, Technique: technique, Outcome: outcome, Note: note}, nil
}

// TestRecordCoverageTool: the tool writes one task-scoped row with the model's
// fields, refuses an unknown outcome, and refuses without a store or task.
func TestRecordCoverageTool(t *testing.T) {
	store := &fakeCoverage{fakeMemory: &fakeMemory{}}
	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(7)
	ts.SetMemory(store)

	text, isErr := callMemory(t, ts.recordCoverage(),
		`{"target":"app.example.com","technique":"sql injection","outcome":"tested","note":"no injectable parameter"}`)
	if isErr {
		t.Fatalf("record_coverage failed: %s", text)
	}
	if store.gotTaskID != 7 || len(store.got) != 4 || store.got[2] != "tested" {
		t.Fatalf("store got task=%d fields=%v", store.gotTaskID, store.got)
	}
	if !strings.Contains(text, `"id":9`) || !strings.Contains(text, `"outcome":"tested"`) {
		t.Fatalf("tool result missing the entry: %s", text)
	}

	if text, isErr = callMemory(t, ts.recordCoverage(),
		`{"target":"a","technique":"b","outcome":"maybe"}`); !isErr || !strings.Contains(text, "outcome must be one of") {
		t.Fatalf("invalid outcome: isError=%v %q", isErr, text)
	}
	if text, isErr = callMemory(t, NewToolSet(nil, "worker").recordCoverage(),
		`{"target":"a","technique":"b","outcome":"tested"}`); !isErr || !strings.Contains(text, "unavailable") {
		t.Fatalf("no store: isError=%v %q", isErr, text)
	}
	noTask := NewToolSet(nil, "worker")
	noTask.SetMemory(store)
	if text, isErr = callMemory(t, noTask.recordCoverage(),
		`{"target":"a","technique":"b","outcome":"tested"}`); !isErr || !strings.Contains(text, "task context") {
		t.Fatalf("no task: isError=%v %q", isErr, text)
	}
}
