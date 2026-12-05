package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	pgdb "github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/evidence"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/report"
)

// Automation settings read per run. A missing or unparseable row keeps the
// shipped default, so an upgrade never turns a feature on by accident.
const (
	settingReportAutoGenerate       = "report_auto_generate"
	settingKnowledgeAutoPromoteUses = "knowledge_auto_promote_uses"
	settingPlanAutoApply            = "plan_auto_apply"
)

// settingInt reads an integer setting, returning def when unset/unparseable.
func settingInt(pg *pgdb.DB, key string, def int) int {
	if pg == nil {
		return def
	}
	v, ok, err := pg.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

// taskReportPath is the stored report's path inside the task workspace, so the
// archive package (which walks the whole task dir) carries it unchanged.
func taskReportPath(dataDir string, taskID int64) string {
	return filepath.Join(dataDir, "tasks", strconv.FormatInt(taskID, 10), "report.md")
}

// writeTaskReportFile writes the Markdown atomically: a temporary file in the
// task dir, then a rename, so a reader never sees half a report.
func writeTaskReportFile(dataDir string, taskID int64, markdown string) error {
	path := taskReportPath(dataDir, taskID)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "report-*.md")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(markdown); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// buildTaskReportInput assembles the task-close report's data from the
// findings table, the coverage ledger and (when a live handle exists) the
// coverage graph. A nil live task leaves Uncovered nil, which renders as
// "could not be determined", never as a clean scope.
func buildTaskReportInput(ctx context.Context, pg *pgdb.DB, assets *pgdb.AssetStore, taskID int64, title, goal string, live *Task, readEvidence func(string) (string, error)) (report.TaskInput, error) {
	findings, err := pg.ListFindingsForExport(pgdb.FindingFilter{TaskID: strconv.FormatInt(taskID, 10)}, nil)
	if err != nil {
		return report.TaskInput{}, err
	}
	coverage, err := pg.ListCoverage(ctx, taskID, 500)
	if err != nil {
		log.Printf("[report] task %d coverage failed: %v", taskID, err)
	}
	records := make([]report.FindingRecord, 0, len(findings))
	for _, f := range findings {
		proof := f.Evidence
		// A report must still show the proof after the row spilled its body to
		// disk: the DB row then holds the path, not the bytes.
		if strings.TrimSpace(proof) == "" && f.EvidencePath != "" && readEvidence != nil {
			if body, err := readEvidence(f.EvidencePath); err == nil {
				proof = body
			} else {
				log.Printf("[report] task %d finding %d evidence read failed: %v", taskID, f.ID, err)
			}
		}
		records = append(records, report.FindingRecord{
			ID: f.ID, VulnClass: f.VulnClass, Name: f.Name, Severity: f.Severity,
			Summary: f.Summary, Evidence: proof, Report: f.Report,
			VerificationStatus: f.VerificationStatus, VerificationNote: f.VerificationNote,
			Counterevidence: f.Counterevidence, ConfidenceRationale: f.ConfidenceRationale,
			ReportState: f.ReportState, DuplicateOf: f.DuplicateOf,
			EvidenceVersion: f.EvidenceVersion, ReportEvidenceVersion: f.ReportEvidenceVersion,
			PoeLevel: f.PoeLevel,
		})
	}
	coverageRecords := make([]report.CoverageRecord, 0, len(coverage))
	for _, c := range coverage {
		coverageRecords = append(coverageRecords, report.CoverageRecord{
			Target: c.Target, Technique: c.Technique, Outcome: c.Outcome, Note: c.Note,
		})
	}
	var uncovered []report.UncoveredAsset
	if live != nil && assets != nil {
		uncovered = uncoveredAssets(assets, live)
	}
	counts := map[string]int{}
	if assets != nil {
		if c, err := assets.CountsByType(); err == nil {
			counts = c
		}
	}
	return report.TaskInput{
		Title: title, Goal: goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: records, Coverage: coverageRecords, Uncovered: uncovered,
	}, nil
}

// generateTaskReport renders and stores the task-close report. It runs beside
// lesson/reflection derivation: best-effort, bounded, log-only, never able to
// fail the status update that triggered it.
func (m *Manager) generateTaskReport(taskID int64) {
	if m == nil || m.pg == nil || taskID <= 0 {
		return
	}
	if !m.pg.GetBool(settingReportAutoGenerate, true) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	task, err := m.pg.GetTask(taskID)
	if err != nil || task == nil {
		if err != nil {
			log.Printf("[report] task %d lookup failed: %v", taskID, err)
		}
		return
	}
	var live *Task
	if t, ok := m.Task(strconv.FormatInt(taskID, 10)); ok {
		live = t
	}
	store := evidence.New(m.pg, m.traffic, filepath.Join(m.dir, "evidence"))
	input, err := buildTaskReportInput(ctx, m.pg, m.assets, taskID, task.Description, task.Goal, live, store.ReadFindingEvidence)
	if err != nil {
		log.Printf("[report] task %d findings failed: %v", taskID, err)
		return
	}
	md := report.TaskMarkdown(input)
	if err := writeTaskReportFile(m.dir, taskID, md); err != nil {
		log.Printf("[report] task %d write failed: %v", taskID, err)
		return
	}
	if _, err := m.pg.MarkTaskReportGenerated(ctx, taskID, "final"); err != nil {
		log.Printf("[report] task %d report state failed: %v", taskID, err)
	}
}

// getTaskReportArtifact serves GET /api/tasks/{id}/report/artifact: the stored
// Markdown, 404 when the task never produced one.
func (s *Server) getTaskReportArtifact(w http.ResponseWriter, r *http.Request) {
	taskID, err := parseTaskID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	body, err := os.ReadFile(taskReportPath(s.m.dir, taskID))
	if errors.Is(err, os.ErrNotExist) {
		writeErr(w, http.StatusNotFound, "no report artifact for this task")
		return
	}
	if err != nil {
		log.Printf("[report] task %d artifact read failed: %v", taskID, err)
		writeErr(w, http.StatusInternalServerError, "report artifact read failed")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// getCoverageLedger serves GET /api/tasks/{id}/coverage-ledger.
func (s *Server) getCoverageLedger(w http.ResponseWriter, r *http.Request) {
	taskID, err := parseTaskID(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	items, err := s.m.pg.ListCoverage(r.Context(), taskID, 2000)
	if err != nil {
		writeKnowledgeError(w, err, "coverage list")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// refreshStaleReports marks findings whose bound evidence moved past their
// stored report and starts one on_finding reporter run per configured trigger.
// queue is the delivery seam: production starts the trigger run, a test records.
func (s *Server) refreshStaleReports(ctx context.Context, queue func(*pgdb.AgentTrigger, pgdb.StaleFinding)) (marked, queued int) {
	stale, err := s.m.pg.MarkStaleReports(ctx, 50)
	if err != nil {
		log.Printf("[report] stale report scan failed: %v", err)
		return 0, 0
	}
	marked = len(stale)
	if marked == 0 || queue == nil {
		return marked, 0
	}
	triggers, err := s.m.pg.ListEnabledTriggers()
	if err != nil {
		log.Printf("[report] stale report triggers failed: %v", err)
		return marked, 0
	}
	for _, tr := range triggers {
		if !tr.OnFinding {
			continue
		}
		for _, f := range stale {
			queue(tr, f)
			queued++
		}
	}
	return marked, queued
}

// queueReportRerun starts the existing on_finding reporter run for a stale
// finding, carrying the finding and the reason in the trigger message.
func (s *Server) queueReportRerun(tr *pgdb.AgentTrigger, f pgdb.StaleFinding) {
	desc, goal := "", ""
	if task, err := s.m.pg.GetTask(f.TaskID); err == nil && task != nil {
		desc, goal = task.Description, task.Goal
	}
	msg := fmt.Sprintf("\n\n[Evidence changed after the stored report]\nFinding: [%s/%s] %s\nRe-read the finding's evidence and update its report; the previous text predates the current evidence_version.",
		f.VulnClass, f.Severity, firstNonEmpty(f.Name, f.Summary))
	s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Re-report · task#%d", f.TaskID), tr.FindingMessage+msg, f.TaskID, true, desc, goal)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
