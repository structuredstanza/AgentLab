package db

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// The coverage ledger is what an engagement actually tried: one row per
// (target, technique, outcome). It exists so a generated report can state
// coverage instead of implying that everything not listed was clean. Rows are
// task-scoped and carry no cross-task meaning.

// CoverageEntry is one tested/blocked/skipped (target, technique) pair.
type CoverageEntry struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	Target    string    `json:"target"`
	Technique string    `json:"technique"`
	Outcome   string    `json:"outcome"`
	Note      string    `json:"note"`
	CreatedAt time.Time `json:"created_at"`
}

// coverageOutcomes mirrors the table's CHECK constraint.
var coverageOutcomes = map[string]bool{
	"tested": true, "not_applicable": true, "blocked": true, "skipped": true,
}

const (
	coverageTargetMax    = 300
	coverageTechniqueMax = 300
	coverageNoteMax      = 1000
)

// AddCoverage records one coverage row. The fields are flattened, capped and
// secret-scrubbed the same way memory is; the target itself stays concrete,
// because this is evidence for the task's own report, not reusable knowledge.
func (d *DB) AddCoverage(ctx context.Context, taskID int64, target, technique, outcome, note string) (CoverageEntry, error) {
	if taskID <= 0 {
		return CoverageEntry{}, fmt.Errorf("coverage needs a task id: %w", ErrMemoryInvalid)
	}
	target = memoryLine(target, coverageTargetMax)
	technique = memoryLine(technique, coverageTechniqueMax)
	note = memoryBody(note, coverageNoteMax)
	if target == "" || technique == "" {
		return CoverageEntry{}, fmt.Errorf("coverage needs a target and a technique: %w", ErrMemoryInvalid)
	}
	outcome = strings.TrimSpace(outcome)
	if !coverageOutcomes[outcome] {
		return CoverageEntry{}, fmt.Errorf("coverage outcome %q: %w", outcome, ErrMemoryInvalid)
	}
	memoryScrub(&target, &technique, &note)
	var e CoverageEntry
	err := d.QueryRowContext(ctx, `
INSERT INTO coverage_ledger(task_id,target,technique,outcome,note)
VALUES($1,$2,$3,$4,$5)
RETURNING id, task_id, target, technique, outcome, note, created_at`,
		taskID, target, technique, outcome, note).
		Scan(&e.ID, &e.TaskID, &e.Target, &e.Technique, &e.Outcome, &e.Note, &e.CreatedAt)
	if err != nil {
		return CoverageEntry{}, fmt.Errorf("add coverage: %w", err)
	}
	return e, nil
}

// ListCoverage returns a task's rows, newest first. limit<=0 defaults to 500 and
// is capped at 2000, which is a report section, not a pager.
func (d *DB) ListCoverage(ctx context.Context, taskID int64, limit int) ([]CoverageEntry, error) {
	if taskID <= 0 {
		return nil, fmt.Errorf("coverage list needs a task id: %w", ErrMemoryInvalid)
	}
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, target, technique, outcome, note, created_at
FROM coverage_ledger
WHERE task_id=$1
ORDER BY created_at DESC, id DESC
LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, fmt.Errorf("list coverage: %w", err)
	}
	defer rows.Close()
	out := []CoverageEntry{}
	for rows.Next() {
		var e CoverageEntry
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Target, &e.Technique, &e.Outcome, &e.Note, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("list coverage: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteCoverageByTask removes a task's coverage rows. The table carries no FK,
// so task deletion (and archive restore) must call this.
func (d *DB) DeleteCoverageByTask(ctx context.Context, taskID int64) (int64, error) {
	res, err := d.ExecContext(ctx, `DELETE FROM coverage_ledger WHERE task_id=$1`, taskID)
	if err != nil {
		return 0, fmt.Errorf("delete coverage: %w", err)
	}
	return res.RowsAffected()
}
