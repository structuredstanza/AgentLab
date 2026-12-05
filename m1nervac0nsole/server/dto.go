package server

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/traffic"
)

// DTO/serialization layer: each handler emits EXACTLY the frontend's spec shapes
// (m1nervac0nsole/web/src/lib/types.ts). These reshape db package structs so the
// internal DB model never leaks over the API. The db structs and the frontend are
// the canonical contracts; this file maps one onto the other.

func i64s(v int64) string { return strconv.FormatInt(v, 10) }

func rfc3339(t time.Time) string { return t.Format(time.RFC3339) }

// rawString stringifies a json.RawMessage, returning "" for empty/nil so omitempty
// fields drop out.
func rawString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	return string(raw)
}

// ---- Task (frontend "Task") ---- created_at as RFC3339, plus a derived status.
type TaskDTO struct {
	ID            string `json:"id"`
	ExplorationID int64  `json:"exploration_id"`
	Name          string `json:"name"` // Optional task name; empty = unnamed
	CategoryID    *int64 `json:"category_id,omitempty"`
	CategoryName  string `json:"category_name,omitempty"`
	Pinned        bool   `json:"pinned"`
	PinnedAt      string `json:"pinned_at,omitempty"`
	Description   string `json:"description"`
	Goal          string `json:"goal"`
	Status        string `json:"status"` // created | running | paused | needs_operator | done | failed | timeout
	// BlockedReason is why a needs_operator task stopped, as the planner reported
	// it; "" for every other status. Filled from PostgreSQL by the task API.
	BlockedReason      string             `json:"blocked_reason"`
	CreatedAt          string             `json:"created_at"`
	CreatedUnix        int64              `json:"created_unix"`       // created_at as unix seconds (for run-duration calc)
	CompletedAt        string             `json:"completed_at"`       // RFC3339 finish time (done/failed); "" if unfinished
	CompletedUnix      int64              `json:"completed_unix"`     // completed_at as unix seconds (0 if unfinished)
	LastActivity       int64              `json:"last_activity_unix"` // unix seconds of the last activity (0 if none)
	Paused             bool               `json:"paused"`
	PausedAt           string             `json:"paused_at,omitempty"`
	PausedUnix         int64              `json:"paused_unix,omitempty"`
	Queued             bool               `json:"queued"`
	Tokens             TokenTotalDTO      `json:"tokens"` // whole-task token consumption
	GoalsTotal         int                `json:"goals_total"`
	GoalsMet           int                `json:"goals_met"`
	InFlight           int                `json:"in_flight"`                // Number of running Workers (intent: state=running)
	Findings           FindingSeverityDTO `json:"findings"`                 // Number of vulnerabilities registered for this task (findings table, bucketed by severity)
	LLMProfileID       *int64             `json:"llm_profile_id,omitempty"` // LLM profile used for this task; nil = default
	LLMProfileIDs      []int64            `json:"llm_profile_ids"`
	ActiveLLMProfileID *int64             `json:"active_llm_profile_id,omitempty"`
	LLMRotate          bool               `json:"llm_rotate"`
	LLMFailoverState   string             `json:"llm_failover_state"`
	LLMFailoverReason  string             `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []string           `json:"source_task_ids"`
	ArchiveBlockedBy   string             `json:"archive_blocked_by_task_id,omitempty"`
	CompanyIDs         []int64            `json:"company_ids"`
	CoverageEnabled    bool               `json:"coverage_enabled"` // Asset coverage feature toggle (determined at creation time)
	PlanQuietMode      bool               `json:"plan_quiet_mode"`
	SpeedProfile       string             `json:"speed_profile"` // stealth|careful|standard|unbound; read from PostgreSQL by the task API
}

// FindingSeverityDTO is the per-severity vulnerability count shown in the task list (critical/high/medium/low).
type FindingSeverityDTO struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// applyTaskBlockedReason fills blocked_reason from the persisted task rows: the
// in-memory task handle carries the status but not the reason, so the task API
// reads it from PostgreSQL.
func applyTaskBlockedReason(dto *TaskDTO, reasons map[int64]string) {
	if dto == nil || len(reasons) == 0 {
		return
	}
	if id, err := strconv.ParseInt(dto.ID, 10, 64); err == nil {
		dto.BlockedReason = reasons[id]
	}
}

func applyTaskArchiveBlocker(dto *TaskDTO, blockers map[int64]int64) {
	if dto == nil || len(blockers) == 0 {
		return
	}
	taskID, err := strconv.ParseInt(dto.ID, 10, 64)
	if err != nil {
		return
	}
	if dependentID := blockers[taskID]; dependentID > 0 {
		dto.ArchiveBlockedBy = strconv.FormatInt(dependentID, 10)
	}
}

// applyTaskSpeedProfile overrides the default speed profile with the persisted
// one; the in-memory task handle does not carry it.
func applyTaskSpeedProfile(dto *TaskDTO, profiles map[int64]string) {
	if dto == nil || len(profiles) == 0 {
		return
	}
	if id, err := strconv.ParseInt(dto.ID, 10, 64); err == nil && profiles[id] != "" {
		dto.SpeedProfile = profiles[id]
	}
}

// applyTaskSpeedProfileOne reads one task's persisted speed profile.
func (s *Server) applyTaskSpeedProfileOne(dto *TaskDTO) {
	id, err := strconv.ParseInt(dto.ID, 10, 64)
	if err != nil {
		return
	}
	if profile, err := s.m.PG().TaskSpeedProfile(id); err == nil {
		dto.SpeedProfile = profile
	}
}

// TokenTotalDTO is a whole-task (all agents) token aggregate.
type TokenTotalDTO struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

func tokenTotalDTO(u db.TokenUsage) TokenTotalDTO {
	return TokenTotalDTO{
		InputTokens:      u.InputTokens,
		OutputTokens:     u.OutputTokens,
		CacheReadTokens:  u.CacheReadTokens,
		CacheWriteTokens: u.CacheWriteTokens,
	}
}

func taskDTO(t *Task, status string) TaskDTO {
	lifecycle := t.lifecycleSnapshot()
	llmState := t.llmStateSnapshot()
	sourceIDs := make([]string, 0, len(lifecycle.SourceTaskIDs))
	for _, id := range lifecycle.SourceTaskIDs {
		sourceIDs = append(sourceIDs, i64s(id))
	}
	profileIDs := append(make([]int64, 0, len(llmState.ProfileIDs)), llmState.ProfileIDs...)
	return TaskDTO{
		ID:                 t.ID,
		ExplorationID:      t.ExpID,
		Name:               lifecycle.Name,
		CategoryID:         lifecycle.CategoryID,
		CategoryName:       lifecycle.CategoryName,
		Pinned:             lifecycle.PinnedAt > 0,
		PinnedAt:           completedRFC(lifecycle.PinnedAt),
		Description:        t.Description,
		Goal:               t.Goal,
		Status:             status,
		CreatedAt:          rfc3339(time.Unix(t.CreatedAt, 0)),
		CreatedUnix:        t.CreatedAt,
		CompletedAt:        completedRFC(lifecycle.CompletedAt),
		CompletedUnix:      lifecycle.CompletedAt,
		Paused:             lifecycle.Paused,
		PausedAt:           completedRFC(lifecycle.PausedAt),
		PausedUnix:         lifecycle.PausedAt,
		Queued:             lifecycle.Queued,
		LLMProfileID:       llmState.ProfileID,
		LLMProfileIDs:      profileIDs,
		ActiveLLMProfileID: llmState.ActiveID,
		LLMRotate:          t.LLMRotate,
		LLMFailoverState:   llmState.FailoverState,
		LLMFailoverReason:  llmState.FailoverReason,
		SourceTaskIDs:      sourceIDs,
		CompanyIDs:         lifecycle.CompanyIDs,
		CoverageEnabled:    t.CoverageEnabled,
		PlanQuietMode:      lifecycle.PlanQuietMode,
		SpeedProfile:       db.SpeedProfileStandard,
	}
}

// completedRFC renders a unix completion time as RFC3339, or "" when unset (0).
func completedRFC(unix int64) string {
	if unix == 0 {
		return ""
	}
	return rfc3339(time.Unix(unix, 0))
}

// ---- TrafficExchange (frontend "TrafficExchange") ---- ts as RFC3339.
type TrafficExchangeDTO struct {
	ID          string `json:"id"`
	TS          string `json:"ts"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	RespLen     int    `json:"resp_len"`
	// TaskID is the run that made the request; absent when no run owns it.
	TaskID int64 `json:"task_id,omitempty"`
}

func trafficDTOs(ex []traffic.ExchangeMeta) []TrafficExchangeDTO {
	out := make([]TrafficExchangeDTO, 0, len(ex))
	for _, e := range ex {
		out = append(out, TrafficExchangeDTO{
			ID:          e.ID,
			TS:          rfc3339(time.Unix(e.TS, 0)),
			Host:        e.Host,
			Method:      e.Method,
			URL:         e.URL,
			Status:      e.Status,
			ContentType: e.ContentType,
			RespLen:     e.RespLen,
			TaskID:      e.TaskID,
		})
	}
	return out
}

// ---- TaskNode (frontend "TaskNode") — frontier, intents, exploration graph nodes ----

type TaskNodeDTO struct {
	ID           string `json:"id"`
	Type         string `json:"type"` // db Node.Kind
	Payload      string `json:"payload,omitempty"`
	Priority     int    `json:"priority"`
	State        string `json:"state"`
	Origin       string `json:"origin"`
	TS           string `json:"ts"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
	DeleteReason string `json:"delete_reason,omitempty"` // Reason for the deletion when the intent is soft-deleted (state='deleted')
}

func taskNodeDTO(n *db.Node) TaskNodeDTO {
	d := TaskNodeDTO{
		ID:           i64s(n.ID),
		Type:         n.Kind,
		Payload:      rawString(n.Payload),
		DeleteReason: n.DeleteReason,
		Priority:     n.Priority,
		State:        n.State,
		Origin:       n.Origin,
		TS:           rfc3339(n.CreatedAt),
	}
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	return d
}

// GoalDTO is a goal node with its payload unpacked into text/vulnclass — the shape
// the overview "Goal Management" UI works with (vs TaskNodeDTO which carries raw payload JSON).
type GoalDTO struct {
	ID        string `json:"id"`
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
	State     string `json:"state"`
	Origin    string `json:"origin,omitempty"`
	TS        string `json:"ts"`
}

func goalDTO(n *db.Node) GoalDTO {
	var p struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return GoalDTO{
		ID:        i64s(n.ID),
		Text:      p.Text,
		VulnClass: p.VulnClass,
		State:     n.State,
		Origin:    n.Origin,
		TS:        rfc3339(n.CreatedAt),
	}
}

func goalDTOs(in []*db.Node) []GoalDTO {
	out := make([]GoalDTO, 0, len(in))
	for _, n := range in {
		out = append(out, goalDTO(n))
	}
	return out
}

// ConstraintDTO is one operation constraint (allow/deny) for the Overview "Constraint Management" UI.
type ConstraintDTO struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // allow | deny
	Text   string `json:"text"`
	Origin string `json:"origin,omitempty"`
	TS     string `json:"ts,omitempty"`
}

func taskNodeDTOs(in []*db.Node) []TaskNodeDTO {
	out := make([]TaskNodeDTO, 0, len(in))
	for _, n := range in {
		out = append(out, taskNodeDTO(n))
	}
	return out
}

// ---- Edge (frontend "Edge") — exploration edges and asset edges ----

type EdgeDTO struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
	Rel string `json:"rel"`
}

func edgeDTO(e db.Edge) EdgeDTO {
	return EdgeDTO{Src: i64s(e.From), Dst: i64s(e.To), Rel: e.Rel}
}

func edgeDTOs(in []db.Edge) []EdgeDTO {
	out := make([]EdgeDTO, 0, len(in))
	for _, e := range in {
		out = append(out, edgeDTO(e))
	}
	return out
}

// ---- Coverage asset references ----

type CoverageAssetRefDTO struct {
	ID           int64  `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

func coverageAssetRefDTO(ref db.AssetRef) CoverageAssetRefDTO {
	out := CoverageAssetRefDTO{
		ID: ref.ID, Kind: ref.Kind, State: ref.State, Summary: ref.Summary, Inherited: ref.Inherited,
	}
	if ref.SourceTaskID > 0 {
		out.SourceTaskID = i64s(ref.SourceTaskID)
	}
	return out
}

// ---- Finding (frontend "Finding") ----

type FindingDTO struct {
	TrafficCount          int                        `json:"traffic_count"`
	EvidenceVersion       int64                      `json:"evidence_version"`
	ReportEvidenceVersion int64                      `json:"report_evidence_version"`
	ReportStale           bool                       `json:"report_stale"`
	TrafficBindings       []db.FindingTrafficBinding `json:"traffic_bindings,omitempty"`

	ID        string `json:"id"`
	FindingID string `json:"finding_id,omitempty"` // standalone findings-table id — the handle for status updates
	Worker    string `json:"worker,omitempty"`     // agent key that recorded the finding; empty on legacy rows (attribution unknown)
	// EvidenceMetadata is true when the server holds evidence artifacts for this
	// finding: a stored evidence body, screenshot files, or bound traffic. It is
	// record metadata, not independent verification of the finding's claim.
	EvidenceMetadata bool   `json:"evidence_metadata,omitempty"`
	VulnClass        string `json:"vulnclass"`
	Name             string `json:"name,omitempty"` // Vulnerability name; when empty, the frontend falls back to displaying vulnclass
	Severity         string `json:"severity"`       // critical | high | medium | low
	Status           string `json:"status"`         // pending | in_progress | confirmed | resolved | fixed | false_positive | ignored | duplicate | risk_accepted
	Summary          string `json:"summary"`
	Evidence         string `json:"evidence"`
	Report           string `json:"report,omitempty"` // Detailed report (Markdown); returned only by the detail endpoint, empty in list responses

	// VerificationState is the machine-checked S1 state, independent of the
	// human triage Status above; verification_note explains a non-verified state.
	VerificationStatus  string   `json:"verification_status"`
	VerificationNote    string   `json:"verification_note,omitempty"`
	Counterevidence     string   `json:"counterevidence,omitempty"`
	ConfidenceRationale string   `json:"confidence_rationale,omitempty"`
	ReportState         string   `json:"report_state"`
	DuplicateOf         string   `json:"duplicate_of,omitempty"`
	EvidenceQuotes      []string `json:"evidence_quotes,omitempty"`
	PoELevel            int      `json:"poe_level"`

	IntentID        string            `json:"intent_id,omitempty"`
	ParamID         string            `json:"param_id,omitempty"`
	TaskID          string            `json:"task_id,omitempty"`
	TaskDescription string            `json:"task_description,omitempty"`
	SourceTaskID    string            `json:"source_task_id,omitempty"`
	Inherited       bool              `json:"inherited,omitempty"`
	Assets          []FindingAssetDTO `json:"assets,omitempty"`
	TS              string            `json:"ts"`
	// Screenshots are the images recorded with the finding, resolved against the
	// workspace. Size lets the detail page skip a thumbnail for a large file.
	Screenshots []FindingScreenshotDTO `json:"screenshots,omitempty"`
}

// FindingScreenshotDTO is one screenshot of a finding; Path is workspace-relative.
type FindingScreenshotDTO struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

// FindingAssetDTO is one asset a finding is anchored to, pre-labelled for display.
type FindingAssetDTO struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// assetLabel renders an asset's most identifying field for compact display.
func assetLabel(a *db.Asset) string {
	switch {
	case a.URL != "":
		if a.Method != "" {
			return a.Method + " " + a.URL
		}
		return a.URL
	case a.Domain != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.Domain, *a.Port)
		}
		return a.Domain
	case a.IP != "":
		if a.Port != nil && *a.Port > 0 {
			return fmt.Sprintf("%s:%d", a.IP, *a.Port)
		}
		return a.IP
	case a.AppName != "":
		return a.AppName
	case a.BundleID != "":
		return a.BundleID
	case a.ServiceName != "":
		return a.ServiceName
	case a.RootDomain != "":
		return a.RootDomain
	default:
		return "#" + i64s(a.ID)
	}
}

// findingPayload mirrors the JSON written by the worker's report_finding tool
// (agent/tools.go addFinding): {vulnclass, severity, summary, evidence:{by,poc}}.
type findingPayload struct {
	VulnClass string          `json:"vulnclass"`
	Name      string          `json:"name"`
	Severity  string          `json:"severity"`
	Summary   string          `json:"summary"`
	Evidence  json.RawMessage `json:"evidence"`
}

// findingEvidence splits a finding node's evidence into the recording agent and
// the inline PoC text. report_finding stores {"by": <agent key>, "poc": <text>};
// a payload written before that shape stored the text itself, so it stays inline
// with no attribution rather than being rendered as JSON.
func findingEvidence(raw json.RawMessage) (worker, poc string) {
	var ev struct {
		By  string `json:"by"`
		Poc string `json:"poc"`
	}
	if err := json.Unmarshal(raw, &ev); err == nil {
		return ev.By, ev.Poc
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return "", text
	}
	return "", rawString(raw)
}

func findingDTO(n *db.Node) FindingDTO {
	var p findingPayload
	_ = json.Unmarshal(n.Payload, &p)
	worker, evidence := findingEvidence(p.Evidence)
	d := FindingDTO{
		ID:                 i64s(n.ID),
		VulnClass:          p.VulnClass,
		Name:               p.Name,
		Severity:           p.Severity,
		Status:             db.FindingPending,
		Summary:            p.Summary,
		Evidence:           evidence,
		Worker:             worker,
		VerificationStatus: db.VerificationUnverified,
		ReportState:        "none",
		TS:                 rfc3339(n.CreatedAt),
	}
	if n.SourceTaskID > 0 {
		d.SourceTaskID = i64s(n.SourceTaskID)
	}
	d.Inherited = n.Inherited
	return d
}

// findingDTOsForTask converts a task's finding nodes to DTOs, stamping each with
// the owning task's id/description so the global Findings page can group across tasks.
// meta maps node id → the standalone findings row (id + status + asset ids), so the
// per-task view shows the same triage state and anchored assets as the global page;
// nodes with no row keep the 'pending' default and no finding_id (not editable).
// assets pre-resolves the anchored asset rows for label rendering.
func findingDTOsForTask(t *Task, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	return findingDTOsForOwner(t.ID, t.Description, in, meta, assets)
}

func findingDTOsForOwner(taskID, description string, in []*db.Node, meta map[int64]db.FindingMeta, assets map[int64]*db.Asset) []FindingDTO {
	out := make([]FindingDTO, 0, len(in))
	for _, n := range in {
		d := findingDTO(n)
		d.TaskID = taskID
		d.TaskDescription = description
		if m, ok := meta[n.ID]; ok {
			d.FindingID = i64s(m.ID)
			d.Status = m.Status
			d.TrafficCount = m.TrafficCount
			if m.VerificationStatus != "" {
				d.VerificationStatus = m.VerificationStatus
			}
			d.VerificationNote = m.VerificationNote
			d.Assets = findingAssetDTOs(m.AssetIDs, assets)
		}
		out = append(out, d)
	}
	return out
}

// findingAssetDTOs maps anchored asset ids to display DTOs, skipping ids whose
// asset row is missing (e.g. deleted).
func findingAssetDTOs(ids []int64, assets map[int64]*db.Asset) []FindingAssetDTO {
	var out []FindingAssetDTO
	for _, aid := range ids {
		if a := assets[aid]; a != nil {
			out = append(out, FindingAssetDTO{ID: i64s(a.ID), Type: a.Type, Label: assetLabel(a)})
		}
	}
	return out
}

// findingFromDB converts a standalone DBFinding row to a FindingDTO. task_id and
// task_description are empty when the originating task has been deleted (NULL).
func findingFromDB(f *db.DBFinding, assets map[int64]*db.Asset) FindingDTO {
	status := f.Status
	if status == "" {
		status = db.FindingPending
	}
	d := FindingDTO{
		ID:        i64s(f.ID),
		FindingID: i64s(f.ID),
		Worker:    f.Worker,
		// Existing columns only: no text heading is trusted as provenance.
		EvidenceMetadata: f.EvidencePath != "" || len(f.Screenshots) > 0 || f.TrafficCount > 0,
		TrafficCount:     f.TrafficCount, EvidenceVersion: f.EvidenceVersion, ReportEvidenceVersion: f.ReportEvidenceVersion,
		ReportStale: f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion, TrafficBindings: f.TrafficBindings,
		VulnClass:           f.VulnClass,
		Name:                f.Name,
		Severity:            f.Severity,
		Status:              status,
		Summary:             f.Summary,
		Evidence:            f.Evidence,
		Report:              f.Report,
		VerificationStatus:  f.VerificationStatus,
		VerificationNote:    f.VerificationNote,
		Counterevidence:     f.Counterevidence,
		ConfidenceRationale: f.ConfidenceRationale,
		ReportState:         f.ReportState,
		DuplicateOf:         duplicateFindingID(f.DuplicateOf),
		EvidenceQuotes:      f.EvidenceQuotes,
		PoELevel:            f.PoeLevel,
		TS:                  rfc3339(f.CreatedAt),
	}
	if d.VerificationStatus == "" {
		d.VerificationStatus = db.VerificationUnverified
	}
	if d.ReportState == "" {
		d.ReportState = "none"
	}
	d.Assets = findingAssetDTOs(f.AssetIDs, assets)
	if f.TaskID != nil {
		d.TaskID = i64s(*f.TaskID)
		d.TaskDescription = f.TaskDescription
	}
	if f.NodeID != nil {
		d.IntentID = "" // node_id is the finding node, not the intent; keep IntentID empty
	}
	return d
}

// duplicateFindingID renders the advisory duplicate link; 0/nil means none.
func duplicateFindingID(id *int64) string {
	if id == nil || *id <= 0 {
		return ""
	}
	return i64s(*id)
}

// resolveFindingEvidence fills Evidence from the content-addressed file when the
// row spilled it (evidence above evidence.InlineEvidenceLimit), so a single
// finding and an export carry the proof the row only points at. List endpoints
// must not call this: the body is unbounded and nobody reads it there.
func (s *Server) resolveFindingEvidence(f *db.DBFinding) {
	if f == nil || f.EvidencePath == "" || f.Evidence != "" {
		return
	}
	body, err := s.evidenceStore().ReadFindingEvidence(f.EvidencePath)
	if err != nil {
		log.Printf("[findings] read spilled evidence for #%d: %v", f.ID, err)
		return
	}
	f.Evidence = body
}

// resolveReportEvidence fills each finding node's evidence from the spilled file
// when its standalone row kept only a path. The deliverable report renders the
// node payload, and the body lives only in the file, so it is read here rather
// than stored back on the node (a list query must not carry it).
func (s *Server) resolveReportEvidence(taskID int64, nodes []*db.Node) {
	rows, err := s.m.pg.Query(`SELECT node_id, evidence_path FROM findings
WHERE task_id=$1 AND node_id IS NOT NULL AND evidence_path <> ''`, taskID)
	if err != nil {
		log.Printf("[report] resolve spilled evidence for task %d: %v", taskID, err)
		return
	}
	defer rows.Close()
	paths := map[int64]string{}
	for rows.Next() {
		var nodeID int64
		var path string
		if err := rows.Scan(&nodeID, &path); err != nil {
			log.Printf("[report] resolve spilled evidence for task %d: %v", taskID, err)
			return
		}
		paths[nodeID] = path
	}
	if err := rows.Err(); err != nil {
		log.Printf("[report] resolve spilled evidence for task %d: %v", taskID, err)
		return
	}
	for i, n := range nodes {
		path := paths[n.ID]
		if path == "" {
			continue
		}
		body, err := s.evidenceStore().ReadFindingEvidence(path)
		if err != nil {
			log.Printf("[report] read spilled evidence for node #%d: %v", n.ID, err)
			continue
		}
		var payload map[string]any
		if err := json.Unmarshal(n.Payload, &payload); err != nil {
			continue
		}
		evidence, _ := payload["evidence"].(map[string]any)
		if evidence == nil {
			evidence = map[string]any{}
		}
		evidence["poc"] = body
		payload["evidence"] = evidence
		raw, err := json.Marshal(payload)
		if err != nil {
			continue
		}
		patched := *n
		patched.Payload = raw
		nodes[i] = &patched
	}
}

// ---- Activity (frontend "Activity") ----

type ActivityDTO struct {
	Seq          int64           `json:"seq"`                 // db Activity.ID
	IntentID     string          `json:"intent_id,omitempty"` // db NodeID
	Worker       string          `json:"worker"`
	TS           string          `json:"ts"` // db CreatedAt
	Kind         string          `json:"kind"`
	Tool         string          `json:"tool,omitempty"`
	ToolUseID    string          `json:"tool_use_id,omitempty"`
	IsError      bool            `json:"is_error"`
	Summary      string          `json:"summary"`
	Detail       string          `json:"detail,omitempty"`
	Metadata     json.RawMessage `json:"metadata,omitempty"`
	SourceTaskID string          `json:"source_task_id,omitempty"`
	Inherited    bool            `json:"inherited,omitempty"`
	MainSeg      *int            `json:"main_seg,omitempty"` // main-agent conversation segment (nil for non-mainagent rows)
	// token usage (set only on kind='result'); used for per-session token totals.
	InputTokens      *int `json:"input_tokens,omitempty"`
	OutputTokens     *int `json:"output_tokens,omitempty"`
	CacheReadTokens  *int `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int `json:"cache_write_tokens,omitempty"`
}

func activityDTO(a db.Activity) ActivityDTO {
	intent := ""
	if a.NodeID != nil {
		intent = i64s(*a.NodeID)
	}
	d := ActivityDTO{
		Seq:              a.ID,
		IntentID:         intent,
		Worker:           a.Worker,
		TS:               rfc3339(a.CreatedAt),
		Kind:             a.Kind,
		Tool:             a.Tool,
		ToolUseID:        a.ToolUseID,
		IsError:          a.IsError,
		Summary:          a.Summary,
		Detail:           a.Detail, // list endpoint leaves this empty (lazy)
		Metadata:         a.Metadata,
		InputTokens:      a.InputTokens,
		OutputTokens:     a.OutputTokens,
		CacheReadTokens:  a.CacheReadTokens,
		CacheWriteTokens: a.CacheWriteTokens,
		MainSeg:          a.MainSeg,
	}
	if a.SourceTaskID > 0 {
		d.SourceTaskID = i64s(a.SourceTaskID)
	}
	d.Inherited = a.Inherited
	return d
}

func activityDTOs(in []db.Activity) []ActivityDTO {
	out := make([]ActivityDTO, 0, len(in))
	for _, a := range in {
		out = append(out, activityDTO(a))
	}
	return out
}

// ---- Agent (frontend "Agent") — string id ----

type AgentDTO struct {
	ID               string `json:"id"`
	Key              string `json:"key"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	Role             string `json:"role"`
	Builtin          bool   `json:"builtin"`
	Enabled          bool   `json:"enabled"`
	MaxTurns         int    `json:"max_turns"`
	RunSecs          int    `json:"run_seconds"`
	WebSearch        bool   `json:"web_search"`
	InteractiveShell bool   `json:"interactive_shell"`
	LLMProfileID     *int64 `json:"llm_profile_id"` // Bound LLM configuration; null=follow the task/global setting
	// Post-trigger handling strategy for P3 (only meaningful for custom agent).
	TriggerRunMode     string `json:"trigger_run_mode"`
	TriggerMergeMode   string `json:"trigger_merge_mode"`
	TriggerMaxParallel int    `json:"trigger_max_parallel"`
	// binding counts (populated only by the list endpoint) — shown on agent cards.
	McpCount   int `json:"mcp_count"`
	SkillCount int `json:"skill_count"`
	ToolCount  int `json:"tool_count"`
}

func agentDTO(a *db.Agent) AgentDTO {
	return AgentDTO{
		ID:                 i64s(a.ID),
		Key:                a.Key,
		Name:               a.Name,
		Description:        a.Description,
		Role:               a.Role,
		Builtin:            a.Builtin,
		Enabled:            a.Enabled,
		MaxTurns:           a.MaxTurns,
		RunSecs:            a.RunSecs,
		WebSearch:          a.WebSearch,
		InteractiveShell:   a.InteractiveShell,
		LLMProfileID:       a.LLMProfileID,
		TriggerRunMode:     a.TriggerRunMode,
		TriggerMergeMode:   a.TriggerMergeMode,
		TriggerMaxParallel: a.TriggerMaxParallel,
	}
}

func agentDTOs(in []*db.Agent) []AgentDTO {
	out := make([]AgentDTO, 0, len(in))
	for _, a := range in {
		out = append(out, agentDTO(a))
	}
	return out
}

// ---- LLMProfile (frontend "LLMProfile") — string id ----

type LLMProfileDTO struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Format          string     `json:"format"`
	AuthMethod      string     `json:"auth_method"`
	BaseURL         string     `json:"base_url,omitempty"`
	Proxy           string     `json:"proxy,omitempty"`
	Model           string     `json:"model"`
	APIKeyHint      string     `json:"api_key_hint,omitempty"`
	RatePerSecond   float64    `json:"rate_per_second"`
	HasGrant        bool       `json:"has_grant"`
	GrantEmail      string     `json:"grant_email,omitempty"`
	GrantExpiry     *time.Time `json:"grant_expiry,omitempty"`
	OAuthError      string     `json:"oauth_error,omitempty"`
	RatePerMinute   float64    `json:"rate_per_minute"`
	ContextWindowK  int        `json:"context_window_k"`
	ThinkingType    string     `json:"thinking_type"`
	ReasoningEffort string     `json:"reasoning_effort"`
	IsDefault       bool       `json:"is_default"`
	// Polling (failover) parameters: a higher priority is selected earlier (the active configuration is always the head of the chain);
	// If pool_exclude=true, it is not used as a failover target, but it can still be explicitly bound by an agent or task.
	Priority    int  `json:"priority"`
	PoolExclude bool `json:"pool_exclude"`
	// Send mode: true=streaming (SSE) | false=non-streaming. No omitempty — false must appear in
	// the response, otherwise the frontend cannot read "non-streaming" and the toggle falls back to the default streaming.
	Streaming bool `json:"streaming"`
	// Per-reply output cap (0=not sent; the server-side default applies), and which request field name it uses
	// (''=max_tokens | 'max_completion_tokens'; only meaningful for the openai format).
	MaxTokens      int    `json:"max_tokens"`
	MaxTokensField string `json:"max_tokens_field"`
	// Custom session header name: when non-empty, every request carries this HTTP header, with the value set to the current session/intent id.
	// ''=not sent. Used by gateways that do prompt caching or sticky routing based on the session-id header.
	SessionHeaderKey string `json:"session_header_key"`
	// User-Agent sent on model requests for this profile; '' = the shared client identity.
	UserAgent string `json:"user_agent"`
	// This configuration's overrides for retries (connection establishment / empty response / same-provider safety window). Each item attempts:
	// 0=inherit global policy | -1=disable retries for this layer | >0=number of attempts; interval_ms: 0=use default exponential backoff |
	// >0 = use this fixed interval in milliseconds instead. All 0 = fully follow the global setting, i.e. the historical behavior.
	Retry           db.RetryOverride          `json:"retry"`
	RefusalFallback []db.RefusalFallbackEntry `json:"refusal_fallback"`
}

func llmProfileDTO(p *db.LLMProfile) LLMProfileDTO {
	fallback := p.RefusalFallback
	if fallback == nil {
		fallback = []db.RefusalFallbackEntry{}
	}
	return LLMProfileDTO{
		ID:               i64s(p.ID),
		Name:             p.Name,
		Format:           p.Format,
		AuthMethod:       p.AuthMethod,
		BaseURL:          p.BaseURL,
		Proxy:            p.Proxy,
		Model:            p.Model,
		APIKeyHint:       p.APIKeyHint,
		RatePerSecond:    p.RatePerSecond,
		RatePerMinute:    p.RatePerMinute,
		ContextWindowK:   p.ContextWindowK,
		ThinkingType:     p.ThinkingType,
		ReasoningEffort:  p.ReasoningEffort,
		IsDefault:        p.IsDefault,
		Priority:         p.Priority,
		PoolExclude:      p.PoolExclude,
		Streaming:        p.Streaming,
		MaxTokens:        p.MaxTokens,
		MaxTokensField:   p.MaxTokensField,
		SessionHeaderKey: p.SessionHeaderKey,
		UserAgent:        p.UserAgent,
		Retry:            p.Retry,
		RefusalFallback:  fallback,
	}
}

// idStrings formats a slice of int64 ids as strings (for visibility agent ids).
func idStrings(in []int64) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, i64s(v))
	}
	return out
}
