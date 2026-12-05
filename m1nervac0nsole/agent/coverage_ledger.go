package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	actool "github.com/structuredstanza/norma/tool"
)

// CoverageStore is the coverage ledger as the tool layer needs it. The task's
// *db.DB already satisfies it, and it is reached through the memory store the
// worker/planner already hold (SetMemory), so no extra wiring is required.
type CoverageStore interface {
	AddCoverage(ctx context.Context, taskID int64, target, technique, outcome, note string) (db.CoverageEntry, error)
}

const coverageOutcomeHint = "tested|not_applicable|blocked|skipped"

// recordCoverage is the worker's coverage write: one (target, technique,
// outcome) row per thing it actually tried, so the final report can state
// coverage instead of implying that everything unlisted was clean. It writes
// through the memory store, which is the same *db.DB the other task tools use.
func (t *ToolSet) recordCoverage() actool.CoreTool {
	return writeTool("record_coverage",
		"Record what you tried against which target and how it ended, so the engagement report states coverage instead of implying the rest of the scope was clean. "+
			"One row per (target, technique): outcome=tested when the technique ran to a conclusion, not_applicable when the target cannot carry it, blocked when something (a control, a timeout, a missing credential) stopped it, skipped when you deliberately did not try. "+
			"Record a technique once per target; do not log every request.",
		obj(map[string]any{
			"target":    str("The asset tested, as the report should name it: host, URL or endpoint"),
			"technique": str("The technique or check attempted, for example \"SQL injection on the login form\" or \"TLS version probe\""),
			"outcome":   str(coverageOutcomeHint),
			"note":      str("Optional: why it ended this way, or what would be needed to finish (max 1000 characters)"),
		}, "target", "technique", "outcome"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			store, ok := t.mem.(CoverageStore)
			if !ok || store == nil {
				return actool.Errorf("record_coverage is unavailable: no coverage ledger is attached to this agent"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("record_coverage needs task context: it writes one task's coverage ledger"), nil
			}
			var a struct {
				Target    string `json:"target"`
				Technique string `json:"technique"`
				Outcome   string `json:"outcome"`
				Note      string `json:"note"`
			}
			_ = json.Unmarshal(in, &a)
			outcome := strings.ToLower(strings.TrimSpace(a.Outcome))
			switch outcome {
			case "tested", "not_applicable", "blocked", "skipped":
			default:
				return actool.Errorf("outcome must be one of " + coverageOutcomeHint), nil
			}
			entry, err := store.AddCoverage(ctx, t.taskID, a.Target, a.Technique, outcome, a.Note)
			if err != nil {
				return actool.Errorf("record_coverage: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"id": entry.ID, "target": entry.Target, "technique": entry.Technique,
				"outcome": entry.Outcome,
			})
		})
}
