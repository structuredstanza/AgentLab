package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/notify"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/plan"
)

// notifyItemForTest is one finding item with more assets and a longer summary
// than the configured caps, so limit application is observable.
func notifyItemForTest() notify.Item {
	return notify.Item{
		Name: "limit probe", Severity: "high",
		Summary: "this summary is deliberately longer than ten runes",
		Assets:  []string{"a.example.com", "b.example.com", "c.example.com"},
	}
}

// notifyMessageForTest builds a digest with n equal items, whose JSON grows
// with n so serialized-size packing has something to trim.
func notifyMessageForTest(n int) notify.Message {
	items := make([]notify.Item, n)
	for i := range items {
		items[i] = notify.Item{
			FindingID: int64(i + 1), Name: strings.Repeat("item ", 10),
			Severity: "high", Summary: strings.Repeat("summary ", 20),
		}
	}
	return notify.Message{Items: items, Batch: true, WindowMinutes: 30}
}

// TestPatchLessonRoute: the owner gate validates the status enum, 404s an
// unknown lesson, and returns the updated row.
func TestPatchLessonRoute(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	mux := http.NewServeMux()
	mux.HandleFunc("PATCH /api/lessons/{id}", s.patchLesson)
	if _, err := m.pg.Exec(`DELETE FROM rsi_lessons WHERE cue LIKE 'mtest w2c patch%'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM rsi_lessons WHERE cue LIKE 'mtest w2c patch%'`) })
	var id int64
	if err := m.pg.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action)
		VALUES('mtest-w2c-patch','positive','mtest w2c patch cue','do x') RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	code, out := knowledgeCall(t, mux, http.MethodPatch, fmt.Sprintf("/api/lessons/%d", id), `{"status":"adopted"}`)
	if code != http.StatusOK {
		t.Fatalf("patch status=%d body=%v", code, out)
	}
	lesson, _ := out["lesson"].(map[string]any)
	if lesson["status"] != "adopted" {
		t.Fatalf("lesson status=%v want adopted: %v", lesson["status"], out)
	}
	if code, _ := knowledgeCall(t, mux, http.MethodPatch, fmt.Sprintf("/api/lessons/%d", id), `{"status":"bogus"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid status code=%d want 400", code)
	}
	if code, _ := knowledgeCall(t, mux, http.MethodPatch, "/api/lessons/999999999", `{"status":"adopted"}`); code != http.StatusNotFound {
		t.Fatalf("unknown lesson code=%d want 404", code)
	}
}

// TestBulkFindingStatusRoute: one POST sets the status on the rows and mirrors
// it into each finding's exploration node.
func TestBulkFindingStatusRoute(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/findings/bulk-status", s.bulkFindingStatus)
	task, err := m.CreateTaskWithOptions("mtest bulk status", "find ssrf", db.TaskCreateOptions{Name: "mtest bulk status"})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	var nodeA, nodeB int64
	for _, name := range []string{"bulk a", "bulk b"} {
		var nodeID int64
		if err := m.pg.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,state,origin)
			VALUES($1,'finding',jsonb_build_object('status','pending','name',$2::text),'confirmed','worker') RETURNING id`,
			task.ExpID, name).Scan(&nodeID); err != nil {
			t.Fatal(err)
		}
		if _, err := m.pg.Exec(`INSERT INTO findings(task_id,node_id,vulnclass,name,summary,severity,status)
			VALUES($1,$2,'xss',$3,'s','high','pending')`, taskID, nodeID, name); err != nil {
			t.Fatal(err)
		}
		if name == "bulk a" {
			nodeA = nodeID
		} else {
			nodeB = nodeID
		}
	}
	body := fmt.Sprintf(`{"ids":[%d,%d,%d],"status":"confirmed"}`, nodeStatusFindingID(t, m, nodeA), nodeStatusFindingID(t, m, nodeB), 999999999)
	code, out := knowledgeCall(t, mux, http.MethodPost, "/api/findings/bulk-status", body)
	if code != http.StatusOK {
		t.Fatalf("bulk status=%d body=%v", code, out)
	}
	if updated, _ := out["updated"].(float64); updated != 2 {
		t.Fatalf("updated=%v want 2: %v", out["updated"], out)
	}
	for _, nodeID := range []int64{nodeA, nodeB} {
		var status string
		if err := m.pg.QueryRow(`SELECT payload->>'status' FROM exploration_nodes WHERE id=$1`, nodeID).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status != "confirmed" {
			t.Fatalf("node %d status=%q want confirmed", nodeID, status)
		}
	}
	if code, _ := knowledgeCall(t, mux, http.MethodPost, "/api/findings/bulk-status", `{"ids":[1],"status":"bogus"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid status code=%d want 400", code)
	}
	if code, _ := knowledgeCall(t, mux, http.MethodPost, "/api/findings/bulk-status", `{"ids":[],"status":"confirmed"}`); code != http.StatusBadRequest {
		t.Fatalf("empty ids code=%d want 400", code)
	}
}

func nodeStatusFindingID(t *testing.T, m *Manager, nodeID int64) int64 {
	t.Helper()
	var id int64
	if err := m.pg.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestCoverageLedgerRoute: recorded rows come back newest-first through the
// contract shape.
func TestCoverageLedgerRoute(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/tasks/{id}/coverage-ledger", s.getCoverageLedger)
	task, err := m.CreateTaskWithOptions("mtest coverage", "probe", db.TaskCreateOptions{Name: "mtest coverage"})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	ctx := context.Background()
	if _, err := m.pg.AddCoverage(ctx, taskID, "app.example.com", "sql injection", "tested", "none"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.AddCoverage(ctx, taskID, "api.example.com", "tls probe", "blocked", "timeout"); err != nil {
		t.Fatal(err)
	}
	code, out := knowledgeCall(t, mux, http.MethodGet, fmt.Sprintf("/api/tasks/%d/coverage-ledger", taskID), "")
	if code != http.StatusOK {
		t.Fatalf("coverage status=%d body=%v", code, out)
	}
	items, _ := out["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("items=%v want 2", out["items"])
	}
	first, _ := items[0].(map[string]any)
	if first["target"] != "api.example.com" || first["outcome"] != "blocked" {
		t.Fatalf("newest coverage row wrong: %v", first)
	}
	if code, _ := knowledgeCall(t, mux, http.MethodGet, "/api/tasks/nope/coverage-ledger", ""); code != http.StatusBadRequest {
		t.Fatalf("bad task code=%d want 400", code)
	}
}

// TestReportAutoGenerateAndArtifact: a terminal task gets a stored Markdown
// report with verification/PoE in it, findings become final, the artifact
// route serves it, and the task archive carries it.
func TestReportAutoGenerateAndArtifact(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/tasks/{id}/report/artifact", s.getTaskReportArtifact)
	task, err := m.CreateTaskWithOptions("mtest report task", "prove ssrf", db.TaskCreateOptions{Name: "mtest report task"})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	var findingID int64
	if err := m.pg.QueryRow(`
INSERT INTO findings(task_id,vulnclass,name,summary,severity,status,verification_status,verification_note,poe_level,evidence_version,report_evidence_version,report_state)
VALUES ($1,'ssrf','Webhook SSRF','fetches internal URLs','high','confirmed','verified','quote matched','3',0,0,'none') RETURNING id`,
		taskID).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	m.generateTaskReport(taskID)
	body, err := os.ReadFile(taskReportPath(m.dir, taskID))
	if err != nil {
		t.Fatalf("report file: %v", err)
	}
	md := string(body)
	for _, want := range []string{"# Penetration Test Report", "Webhook SSRF", "verification: verified", "PoE level: 3", "Proof strength**: strong"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q:\n%s", want, md)
		}
	}
	row, err := m.pg.GetFinding(findingID)
	if err != nil || row == nil {
		t.Fatalf("finding: %v", err)
	}
	if row.ReportState != "final" || row.ReportEvidenceVersion != row.EvidenceVersion {
		t.Fatalf("report state not final-after-generate: %+v", row)
	}
	code, out := knowledgeCall(t, mux, http.MethodGet, fmt.Sprintf("/api/tasks/%d/report/artifact", taskID), "")
	if code != http.StatusOK {
		t.Fatalf("artifact status=%d body=%v", code, out)
	}
	if code, _ := knowledgeCall(t, mux, http.MethodGet, "/api/tasks/987654321/report/artifact", ""); code != http.StatusNotFound {
		t.Fatalf("missing artifact code=%d want 404", code)
	}

	// The archive package walks the task workspace, so the report travels with it.
	stage, err := stageTaskArchiveFiles(m.dir, 4242, task.ID, task.ExpID)
	if err != nil {
		t.Fatalf("stage archive: %v", err)
	}
	defer func() { _ = stage.rollback() }()
	staged := filepath.Join(stage.payload, "files", "tasks", task.ID, "report.md")
	if _, err := os.Stat(staged); err != nil {
		t.Fatalf("archive payload missing the report: %v", err)
	}
}

// TestReportAutoGenerateOff: the switch keeps the close hook from writing.
func TestReportAutoGenerateOff(t *testing.T) {
	m, _, _ := memoryTestServer(t)
	task, err := m.CreateTaskWithOptions("mtest report off", "probe", db.TaskCreateOptions{Name: "mtest report off"})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if err := m.pg.SetBool(settingReportAutoGenerate, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingReportAutoGenerate) })
	m.generateTaskReport(taskID)
	if _, err := os.Stat(taskReportPath(m.dir, taskID)); !os.IsNotExist(err) {
		t.Fatalf("report written with report_auto_generate off: %v", err)
	}
}

// TestNotifyPutLimitsRoute: the limits route validates the caps and stores the
// partial body, and meta reports the new values.
func TestNotifyPutLimitsRoute(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/notify/limits", s.notifyPutLimits)
	mux.HandleFunc("GET /api/notify/meta", s.notifyMeta)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingNotifySummaryMaxRunes, settingNotifyAssetsMaxShown)
	})
	code, out := knowledgeCall(t, mux, http.MethodPut, "/api/notify/limits", `{"summary_max_runes":77,"assets_max_shown":2}`)
	if code != http.StatusOK {
		t.Fatalf("limits status=%d body=%v", code, out)
	}
	if out["summary_max_runes"] != float64(77) || out["assets_max_shown"] != float64(2) {
		t.Fatalf("limits response %v", out)
	}
	code, out = knowledgeCall(t, mux, http.MethodGet, "/api/notify/meta", "")
	if code != http.StatusOK {
		t.Fatalf("meta status=%d body=%v", code, out)
	}
	limits, _ := out["limits"].(map[string]any)
	if limits["summary_max_runes"] != float64(77) || limits["assets_max_shown"] != float64(2) {
		t.Fatalf("meta limits %v", out["limits"])
	}
	for _, body := range []string{`{"summary_max_runes":4001}`, `{"assets_max_shown":51}`, `{"assets_max_shown":-1}`} {
		if code, _ := knowledgeCall(t, mux, http.MethodPut, "/api/notify/limits", body); code != http.StatusBadRequest {
			t.Fatalf("%s code=%d want 400", body, code)
		}
	}
}

// TestKnowledgeDisputedFilterRoute: disputed=1/0 narrows the list to flagged or
// unflagged entries; a bad value is a 400.
func TestKnowledgeDisputedFilterRoute(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	mux := knowledgeTestMux(s)
	tag := "mtestdisputedrow"
	if _, err := m.pg.Exec(`DELETE FROM knowledge_entries WHERE $1 = ANY(tags)`, tag); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM knowledge_entries WHERE $1 = ANY(tags)`, tag) })
	ctx := context.Background()
	flagged, _, err := m.pg.AddKnowledge(ctx, db.KnowledgeInput{Scope: "global", Kind: "note", Title: "mtest disputed one", Status: "adopted", Source: "operator", Tags: []string{tag}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.pg.AddKnowledge(ctx, db.KnowledgeInput{Scope: "global", Kind: "note", Title: "mtest disputed two", Status: "adopted", Source: "operator", Tags: []string{tag}}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE knowledge_entries SET disputed=true WHERE id=$1`, flagged.ID); err != nil {
		t.Fatal(err)
	}
	code, out := knowledgeCall(t, mux, http.MethodGet, "/api/knowledge?tag="+tag, "")
	if code != http.StatusOK {
		t.Fatalf("tag list status=%d body=%v", code, out)
	}
	if entries, _ := out["entries"].([]any); len(entries) != 2 {
		t.Fatalf("tag filter returned %v entries, want 2: %v", len(entries), out)
	}
	code, out = knowledgeCall(t, mux, http.MethodGet, "/api/knowledge?disputed=1&tag="+tag, "")
	if code != http.StatusOK {
		t.Fatalf("disputed list status=%d body=%v", code, out)
	}
	entries, _ := out["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("disputed entries=%v want one", out["entries"])
	}
	code, out = knowledgeCall(t, mux, http.MethodGet, "/api/knowledge?disputed=0&tag="+tag, "")
	if code != http.StatusOK {
		t.Fatalf("undisputed list status=%d body=%v", code, out)
	}
	entries, _ = out["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("undisputed entries=%v want one", out["entries"])
	}
	if code, _ := knowledgeCall(t, mux, http.MethodGet, "/api/knowledge?disputed=maybe", ""); code != http.StatusBadRequest {
		t.Fatalf("invalid disputed code=%d want 400", code)
	}
}

// TestTerminalCloseQueuesKnowledgeReportAndNotice: one terminal status write
// drafts knowledge candidates, stores the report, and announces the count.
func TestTerminalCloseQueuesKnowledgeReportAndNotice(t *testing.T) {
	m, _, _ := memoryTestServer(t)
	task, err := m.CreateTaskWithOptions("mtest terminal close", "prove ssrf", db.TaskCreateOptions{Name: "mtest terminal close"})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if _, err := m.pg.Exec(`
INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
VALUES ($1,'ssrf','Terminal SSRF','fetches internal URLs','high','confirmed')`, taskID); err != nil {
		t.Fatal(err)
	}
	noticed := make(chan string, 1)
	m.SetTaskCloseNotice(func(text string, gotTaskID int64) {
		if gotTaskID == taskID {
			select {
			case noticed <- text:
			default:
			}
		}
	})
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	candidates, err := m.pg.ListKnowledge(context.Background(), db.KnowledgeFilter{TaskID: taskID, Source: "reflection"})
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) != 1 || candidates[0].Title != "Finding: Terminal SSRF" {
		t.Fatalf("close-time candidates = %+v", candidates)
	}
	if _, err := os.Stat(taskReportPath(m.dir, taskID)); err != nil {
		t.Fatalf("terminal report not written: %v", err)
	}
	select {
	case text := <-noticed:
		if !strings.Contains(text, "1 knowledge candidate(s) queued") {
			t.Fatalf("close notice = %q", text)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("task-close notice was not emitted")
	}
}

// TestKnowledgeUnusedRoute: ?unused=1 narrows the operator list to adopted
// entries nothing retrieved.
func TestKnowledgeUnusedRoute(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	mux := knowledgeTestMux(s)
	tag := fmt.Sprintf("mtestunused%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM knowledge_entries WHERE $1 = ANY(tags)`, tag) })
	ctx := context.Background()
	used, _, err := m.pg.AddKnowledge(ctx, db.KnowledgeInput{Scope: "global", Kind: "note", Title: "mtest unused used " + tag, Status: "adopted", Source: "operator", Tags: []string{tag}})
	if err != nil {
		t.Fatal(err)
	}
	never, _, err := m.pg.AddKnowledge(ctx, db.KnowledgeInput{Scope: "global", Kind: "note", Title: "mtest unused never " + tag, Status: "adopted", Source: "operator", Tags: []string{tag}})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.RecordKnowledgeUsage(ctx, 0, "chat", []int64{used.ID}); err != nil {
		t.Fatal(err)
	}
	code, out := knowledgeCall(t, mux, http.MethodGet, "/api/knowledge?unused=1&tag="+tag, "")
	if code != http.StatusOK {
		t.Fatalf("unused list status=%d body=%v", code, out)
	}
	entries, _ := out["entries"].([]any)
	if len(entries) != 1 {
		t.Fatalf("unused entries=%v want one", out["entries"])
	}
	entry, _ := entries[0].(map[string]any)
	if id, _ := entry["id"].(float64); int64(id) != never.ID {
		t.Fatalf("unused entry id=%v want %d", entry["id"], never.ID)
	}
}

// TestPlanToolAutoAppliesDraft: the drafting tool now applies a clean draft
// itself when plan_auto_apply is on, and leaves an inclusion for review.
func TestPlanToolAutoAppliesDraft(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	ctx := context.Background()
	task, err := m.CreateTaskWithOptions("mtest plan tool auto", "probe", db.TaskCreateOptions{Name: "mtest plan tool auto"})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if err := m.pg.SetBool(settingPlanAutoApply, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingPlanAutoApply) })
	proposal := plan.Proposal{
		Summary: "mtest tool auto",
		Goals:   []plan.Goal{{Ref: "g1", Text: "prove ssrf"}},
		Intents: []plan.Intent{{Ref: "i1", Summary: "probe login", Goal: "g1"}},
	}
	raw, _ := json.Marshal(proposal)
	if _, err := s.storePlanDraft(ctx, "draft_plan", taskID, proposal, raw); err != nil {
		t.Fatalf("storePlanDraft: %v", err)
	}
	drafts, err := m.pg.ListPlanDrafts(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(drafts) != 1 || drafts[0].Status != "applied" {
		t.Fatalf("clean draft auto-apply = %+v, want one applied draft", drafts)
	}
	widening := plan.Proposal{
		Summary: "mtest tool widen",
		Scope:   []plan.Scope{{Effect: "include", Kind: "subdomain", Value: "extra.example.com"}},
	}
	raw, _ = json.Marshal(widening)
	if _, err := s.storePlanDraft(ctx, "draft_plan", taskID, widening, raw); err != nil {
		t.Fatalf("storePlanDraft widen: %v", err)
	}
	drafts, err = m.pg.ListPlanDrafts(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	applied, pending := 0, 0
	for _, d := range drafts {
		switch d.Status {
		case "applied":
			applied++
		case "draft":
			pending++
		}
	}
	if applied != 1 || pending != 1 {
		t.Fatalf("drafts = %+v, want one applied and the inclusion still pending", drafts)
	}
}

// TestReportEndpointRendersProofStrength: GET /api/report uses the task report
// renderer, so verification/PoE and coverage appear in the served Markdown.
func TestReportEndpointRendersProofStrength(t *testing.T) {
	m, s, token := memoryTestServer(t)
	task, err := m.CreateTaskWithOptions("mtest report endpoint", "prove ssrf", db.TaskCreateOptions{Name: "mtest report endpoint"})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	if _, err := m.pg.Exec(`
INSERT INTO findings(task_id,vulnclass,name,summary,severity,status,verification_status,verification_note,poe_level)
VALUES ($1,'ssrf','Endpoint SSRF','fetches internal URLs','high','confirmed','verified','quote matched',2)`, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.AddCoverage(context.Background(), taskID, "app.example.com", "ssrf probe", "tested", "none"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/report?task="+task.ID, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("report status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{"Endpoint SSRF", "Proof strength**: strong", "verification: verified", "PoE level: 2", "ssrf probe"} {
		if !strings.Contains(body, want) {
			t.Fatalf("report missing %q:\n%s", want, body)
		}
	}
}

// TestPlanAutoApply: a clean non-widening draft applies when the switch is on;
// an inclusion or a validation error stays for review; off means no write.
func TestPlanAutoApply(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	ctx := context.Background()
	task, err := m.CreateTaskWithOptions("mtest plan auto", "probe", db.TaskCreateOptions{Name: "mtest plan auto"})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	clean := json.RawMessage(`{"summary":"mtest auto","goals":[{"ref":"g1","text":"prove ssrf"}],` +
		`"intents":[{"ref":"i1","summary":"probe login","goal":"g1"}]}`)
	include := json.RawMessage(`{"summary":"mtest widen","scope":[{"effect":"include","kind":"subdomain","value":"extra.example.com"}]}`)
	broken := json.RawMessage(`{"summary":"","goals":[{"ref":"g1","text":""}]}`)

	if err := m.pg.SetBool(settingPlanAutoApply, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingPlanAutoApply) })

	for _, tc := range []struct {
		name     string
		proposal json.RawMessage
		want     bool
	}{
		{"clean", clean, true},
		{"include", include, false},
		{"invalid", broken, false},
	} {
		draft, err := m.pg.CreatePlanDraft(ctx, taskID, tc.name, tc.proposal)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.autoApplyPlanDraft(ctx, taskID, draft.ID); got != tc.want {
			t.Fatalf("%s: autoApply=%v want %v", tc.name, got, tc.want)
		}
		got, err := m.pg.GetPlanDraft(ctx, draft.ID)
		if err != nil || got == nil {
			t.Fatalf("%s: draft reload: %v", tc.name, err)
		}
		wantStatus := "draft"
		if tc.want {
			wantStatus = "applied"
		}
		if got.Status != wantStatus {
			t.Fatalf("%s: draft status=%q want %q", tc.name, got.Status, wantStatus)
		}
	}
	if err := m.pg.SetBool(settingPlanAutoApply, false); err != nil {
		t.Fatal(err)
	}
	draft, err := m.pg.CreatePlanDraft(ctx, taskID, "off", clean)
	if err != nil {
		t.Fatal(err)
	}
	if s.autoApplyPlanDraft(ctx, taskID, draft.ID) {
		t.Fatal("auto-apply ran with plan_auto_apply off")
	}
}

// TestNotifyLimitsAndDigestPacking: the settings are read with defaults and
// caps, are applied to one item, and oversized digest bodies lose whole items
// (never half an item).
func TestNotifyLimitsAndDigestPacking(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	n := newNotifier(s)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2)`, settingNotifySummaryMaxRunes, settingNotifyAssetsMaxShown)
	})
	if got := n.limits(); got.SummaryRunes != notifyDefaultSummaryRunes || got.AssetsShown != notifyDefaultAssetsShown {
		t.Fatalf("defaults = %+v", got)
	}
	if err := m.pg.SetSetting(settingNotifySummaryMaxRunes, "10"); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(settingNotifyAssetsMaxShown, "1"); err != nil {
		t.Fatal(err)
	}
	if got := n.limits(); got.SummaryRunes != 10 || got.AssetsShown != 1 {
		t.Fatalf("stored limits = %+v", got)
	}
	item := applyNotifyLimits(notifyItemForTest(), n.limits())
	if len([]rune(item.Summary)) > 12 || len(item.Assets) != 1 {
		t.Fatalf("limits not applied: summary=%q assets=%v", item.Summary, item.Assets)
	}
	if notifyLimitValue("5000", true, notifyDefaultSummaryRunes, notifySummaryMaxRunesCap) != notifyDefaultSummaryRunes {
		t.Fatal("a value over the cap must fall back to the default")
	}

	msg := notifyMessageForTest(4)
	deliveries := make([]*db.NotificationDelivery, len(msg.Items))
	for i := range deliveries {
		deliveries[i] = &db.NotificationDelivery{ID: int64(i + 1)}
	}
	packed, kept := packDigestMessage(msg, deliveries, 600)
	if len(packed.Items) != len(kept) || len(packed.Items) == 0 || len(packed.Items) >= len(msg.Items) {
		t.Fatalf("packing kept %d/%d items (deliveries %d)", len(packed.Items), len(msg.Items), len(kept))
	}
	if raw, err := json.Marshal(packed); err != nil || len(raw) > 600 {
		t.Fatalf("packed body %d bytes (err %v), cap 600", len(raw), err)
	}
}

// TestTaskCloseNotice: the close digest reaches a configured channel with the
// candidate count in its title.
func TestTaskCloseNotice(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	t.Setenv("M1NERVAC0NSOLE_NOTIFY_ALLOW_LOCAL", "1")
	got := make(chan string, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		select {
		case got <- string(raw):
		default:
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer receiver.Close()
	enabled := true
	cfg, _ := json.Marshal(map[string]any{"url": receiver.URL})
	channelID, err := m.pg.SaveNotificationChannel(context.Background(), &db.NotificationChannel{
		Name: "mtest w2c close notice", Kind: "webhook", Enabled: &enabled, Config: cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM notification_channels WHERE id=$1`, channelID) })

	newNotifier(s).taskCloseNotice(7, "2 knowledge candidate(s) queued for review")
	select {
	case body := <-got:
		if !strings.Contains(body, "knowledge candidate(s) queued") {
			t.Fatalf("notice body missing the count: %s", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no notification request reached the receiver")
	}
}

// TestRefreshStaleReports: a bumped finding is marked stale and one run is
// queued per configured on_finding trigger; no trigger means no run.
func TestRefreshStaleReports(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	ctx := context.Background()
	task, err := m.CreateTaskWithOptions("mtest stale report", "probe", db.TaskCreateOptions{Name: "mtest stale report"})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() { _ = m.pg.DeleteTask(taskID) }()
	var findingID int64
	if err := m.pg.QueryRow(`
INSERT INTO findings(task_id,vulnclass,name,summary,severity,status,evidence_version,report_evidence_version,report_state)
VALUES ($1,'xss','re-report probe','s','high','confirmed',4,2,'final') RETURNING id`, taskID).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	marked, queued := s.refreshStaleReports(ctx, func(*db.AgentTrigger, db.StaleFinding) {})
	if marked == 0 || queued != 0 {
		t.Fatalf("no-trigger refresh marked=%d queued=%d", marked, queued)
	}
	tr, err := m.pg.CreateTrigger(&db.AgentTrigger{AgentKey: "mtest-w2c-reporter", Enabled: true, OnFinding: true, FindingMessage: "re-read"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTrigger(tr.ID) }()
	var seen []db.StaleFinding
	triggered := 0
	marked, queued = s.refreshStaleReports(ctx, func(got *db.AgentTrigger, f db.StaleFinding) {
		if got.ID == tr.ID {
			triggered++
		}
		seen = append(seen, f)
	})
	if marked != 0 || queued != 0 || triggered != 0 {
		t.Fatalf("already-stale finding refreshed again: marked=%d queued=%d", marked, queued)
	}
	if _, err := m.pg.Exec(`UPDATE findings SET report_state='final' WHERE id=$1`, findingID); err != nil {
		t.Fatal(err)
	}
	seen = nil
	triggered = 0
	marked, queued = s.refreshStaleReports(ctx, func(got *db.AgentTrigger, f db.StaleFinding) {
		if got.ID == tr.ID {
			triggered++
		}
		seen = append(seen, f)
	})
	if marked != 1 || queued == 0 || triggered != 1 || len(seen) != queued || seen[0].ID != findingID {
		t.Fatalf("refresh marked=%d queued=%d triggered=%d seen=%+v", marked, queued, triggered, seen)
	}
}
