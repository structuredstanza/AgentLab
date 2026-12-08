// Package llmrec implements a recording decorator for llm.Provider. It intercepts
// every Stream call, captures the full request and accumulated response, and
// persists them to PostgreSQL for later inspection.
package llmrec

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/norma/llm"
	"github.com/structuredstanza/norma/transcript"
)

type taskIDContextKey struct{}
type workerContextKey struct{}
type handoffContextKey struct{}
type intentIDContextKey struct{}
type turnMetaContextKey struct{}

// TurnMetadata carries wake-phase trajectory linkage for an LLM call.
type TurnMetadata struct {
	IntentID        int64  `json:"intent_id,omitempty"`
	TurnIndex       int    `json:"turn_index,omitempty"`
	ParentRecordID  int64  `json:"parent_record_id,omitempty"`
	VerifierOutcome string `json:"verifier_outcome,omitempty"`
}

// WithIntentID attaches the exploration intent id owning this LLM call.
func WithIntentID(ctx context.Context, intentID int64) context.Context {
	if intentID <= 0 {
		return ctx
	}
	return context.WithValue(ctx, intentIDContextKey{}, intentID)
}

// IntentIDFrom returns the explicit intent id attached to ctx, or 0.
func IntentIDFrom(ctx context.Context) int64 {
	if ctx == nil {
		return 0
	}
	id, _ := ctx.Value(intentIDContextKey{}).(int64)
	if id <= 0 {
		return 0
	}
	return id
}

// WithTurnMetadata attaches wake-phase turn linkage and verifier outcome to ctx.
func WithTurnMetadata(ctx context.Context, meta TurnMetadata) context.Context {
	return context.WithValue(ctx, turnMetaContextKey{}, meta)
}

// TurnMetadataFrom retrieves wake-phase turn metadata from ctx.
func TurnMetadataFrom(ctx context.Context) (TurnMetadata, bool) {
	if ctx == nil {
		return TurnMetadata{}, false
	}
	meta, ok := ctx.Value(turnMetaContextKey{}).(TurnMetadata)
	return meta, ok
}

// HandoffMetadata records explicit readable-history refusal fallback transition metadata.
type HandoffMetadata struct {
	FromModels  []string `json:"from_models,omitempty"`
	ToModel     string   `json:"to_model,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	PrefixCount int      `json:"prefix_count,omitempty"`
}

// WithHandoffMetadata attaches refusal fallback readable-history handoff metadata to the context.
func WithHandoffMetadata(ctx context.Context, meta HandoffMetadata) context.Context {
	return context.WithValue(ctx, handoffContextKey{}, meta)
}

// HandoffMetadataFrom retrieves handoff metadata from ctx, or false if not present.
func HandoffMetadataFrom(ctx context.Context) (HandoffMetadata, bool) {
	if ctx == nil {
		return HandoffMetadata{}, false
	}
	v, ok := ctx.Value(handoffContextKey{}).(HandoffMetadata)
	return v, ok
}

// WithTaskID attaches the owning task registry id to an LLM call. Session ids
// are based on exploration ids, which are not interchangeable with task ids.
func WithTaskID(ctx context.Context, taskID string) context.Context {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ctx
	}
	return context.WithValue(ctx, taskIDContextKey{}, taskID)
}

// TaskIDFrom returns the explicit task registry id attached by the task runtime.
func TaskIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	taskID, _ := ctx.Value(taskIDContextKey{}).(string)
	return strings.TrimSpace(taskID)
}

// WithWorker overrides the agent-lane ("worker") label for an LLM call. The lane
// is normally parsed from the transcript session id (exp<N>-<role>); calls made
// outside the engine's worker/planner sessions — e.g. the intercept fallback judge
// — carry no such session, so they attach their lane explicitly here. This lets the
// usage ledger single out that spend (worker='judge') for the config page.
func WithWorker(ctx context.Context, worker string) context.Context {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return ctx
	}
	return context.WithValue(ctx, workerContextKey{}, worker)
}

// workerFrom returns the explicit lane override, or "" when none is set.
func workerFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	worker, _ := ctx.Value(workerContextKey{}).(string)
	return strings.TrimSpace(worker)
}

type sessionTurnState struct {
	turnIndex    int
	lastRecordID int64
}

var errStreamAborted = errors.New("stream consumer aborted")

// Recorder wraps an llm.Provider and records every completion call.
type Recorder struct {
	inner llm.Provider
	pg    *db.DB
	model string // model name (from config, not in CompletionRequest)
	prof  string // LLM profile name (from llm_profiles)
	// thinkingType / reasoningEffort are config-level thinking parameters (the thinking on/off switch and thinking intensity). They are
	// injected into the actual HTTP body from the provider config inside norma's buildBody(), and do not appear on
	// CompletionRequest, so Recorder must carry a separate copy here and write it into the recording during serialization.
	thinkingType    string
	reasoningEffort string
	enabled         func() bool // reports whether recording is currently on; nil = always record
	spillDir        string

	turnMu   sync.Mutex
	turns    map[string]sessionTurnState
	insertFn func(*db.LLMRecord) error // nil in production (uses pg.InsertLLMRecord)
}

// Wrap returns a Provider that records calls to pg when enabled() reports true.
// profName is the LLM profile name (e.g. "default"); may be empty. thinkingType /
// reasoningEffort are the config-level thinking params actually sent to the API
// (empty = not sent). A nil enabled predicate records unconditionally.
func Wrap(inner llm.Provider, pg *db.DB, model, profName, thinkingType, reasoningEffort string, enabled func() bool) *Recorder {
	return &Recorder{
		inner: inner, pg: pg, model: model, prof: profName,
		thinkingType: thinkingType, reasoningEffort: reasoningEffort, enabled: enabled,
	}
}

// SetSpillDir configures the directory where response bodies larger than
// maxCaptureBytes are spilled as content-addressed <sha256>.raw files.
func (r *Recorder) SetSpillDir(dir string) {
	r.spillDir = strings.TrimSpace(dir)
}

func (r *Recorder) effectiveSpillDir() string {
	if r.spillDir != "" {
		return r.spillDir
	}
	return strings.TrimSpace(os.Getenv("M1NERVAC0NSOLE_LLM_SPILL_DIR"))
}

func (r *Recorder) RequiresComplete() bool { return llm.RequiresComplete(r.inner) }

func (r *Recorder) PrepareModelCall(ctx context.Context, req llm.CompletionRequest, nonStreaming bool) (context.Context, bool, error) {
	return llm.PrepareModelCall(ctx, r.inner, req, nonStreaming)
}

// parseSession extracts task id and worker role from session strings like
// "exp1-worker-i3" → ("1", "worker") or "exp2-planner" → ("2", "planner").
func parseSession(s string) (taskID, worker string) {
	// format: exp<N>-<role>[-suffix]
	if !strings.HasPrefix(s, "exp") {
		return "", ""
	}
	rest := s[3:] // after "exp"
	// split task number
	i := strings.IndexByte(rest, '-')
	if i < 0 {
		return rest, ""
	}
	taskID = rest[:i]
	rest = rest[i+1:]
	// worker role is up to the next '-' (e.g. "worker" from "worker-i3")
	if j := strings.IndexByte(rest, '-'); j >= 0 {
		worker = rest[:j]
	} else {
		worker = rest
	}
	return taskID, worker
}

// parseSessionIntent extracts a positive intent id from session strings like
// "exp1-worker-i3" or "exp1-worker-i3-r2". Returns 0 when absent.
func parseSessionIntent(s string) int64 {
	_, rest, ok := strings.Cut(s, "-")
	if !ok {
		return 0
	}
	for _, part := range strings.Split(rest, "-") {
		if len(part) >= 2 && part[0] == 'i' {
			if id, err := strconv.ParseInt(part[1:], 10, 64); err == nil && id > 0 {
				return id
			}
		}
	}
	return 0
}

// Stream implements llm.Provider. It delegates to the inner provider, accumulates
// the streamed events to reconstruct the response, and records the full exchange.
//
// The session identifier (e.g. "exp1-worker-i3") is carried on ctx by the norma
// harness via transcript.WithSessionID; reading it per-call is race-free even when
// planner and multiple workers share one Recorder instance.
func (r *Recorder) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	// Body recording (the heavy debug trace: full request/response) is gated by the
	// llm_record setting. Lightweight usage metering always runs — it powers token
	// stats and must be complete even for interrupted/failed runs, so it is NOT
	// gated. Only body serialization + response accumulation are skipped when off.
	ctx = EnsureRefusalSink(ctx)
	recordBodies := r.enabled == nil || r.enabled()
	start := time.Now()
	telemetry := r.pg != nil && ContextTelemetryEnabled()
	var (
		metrics  ContextMetrics
		msgsJSON json.RawMessage
	)
	if telemetry {
		metrics, msgsJSON = measureContext(req, recordBodies)
	}
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	expID := db.ParseExpID(parsedID)
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		// Backward compatibility for non-task callers. For task calls, the task
		// runtime always supplies the registry id explicitly.
		taskID = parsedID
	}

	// Serialize the request only when storing bodies (this is the expensive part).
	// Alongside it, attach a Capture so the HTTP transport can hand back the
	// untouched wire bodies — the normalized view below cannot reconstruct them
	// (tool schemas are dropped, tool_use blocks never reach this layer, and the
	// SSE framing is already decoded). See capture.go.
	reqBody := ""
	var capt *Capture
	if recordBodies {
		reqBody = r.serializeRequestWithContext(ctx, req, msgsJSON)
		ctx, capt = NewCaptureWithSpill(ctx, r.effectiveSpillDir())
	}

	return func(yield func(llm.StreamEvent, error) bool) {
		var (
			textBuf     strings.Builder
			thinkingBuf strings.Builder
			toolCalls   []recordedToolStream
			usage       llm.Usage
			stopReason  string
			streamErr   error
		)

		streamDone := false
		finished := false
		finish := func(err error) {
			if finished {
				return
			}
			finished = true
			if err == nil && !streamDone {
				err = errStreamAborted
			}
			status := callStatus(ctx, stopReason, err)
			// Lightweight metering row — always written.
			r.recordUsage(taskID, expID, worker, usage, int(time.Since(start).Milliseconds()), status)
			if telemetry {
				r.recordContext(taskID, worker, metrics, usage, status)
			}
			// Heavy trace row — only when body recording is on.
			if recordBodies {
				msg := streamedToolMessage(toolCalls)
				r.record(ctx, session, taskID, worker, reqBody, capt, start, msg, textBuf.String(), thinkingBuf.String(), usage, stopReason, err, status)
			}
		}
		defer func() { finish(ctx.Err()) }()

		for ev, err := range r.inner.Stream(ctx, req) {
			if err != nil {
				streamErr = err
				streamDone = true
				finish(streamErr)
				if !yield(ev, err) {
					return
				}
				return
			}
			// Always track usage (cheap); accumulate text/thinking/tool_calls only for bodies.
			// Anthropic (and the other providers) split token usage across events:
			// message_start carries ONLY the input side (input + cache), message_delta
			// ONLY the output. They must be FOLDED with Add — overwriting on delta
			// would zero out the input already counted at start (mirrors the SDK's own
			// llm.Accumulator; see norma/llm/accumulate.go).
			switch ev.Type {
			case llm.SETextDelta:
				if recordBodies {
					textBuf.WriteString(ev.Text)
				}
			case llm.SEThinkingDelta:
				if recordBodies {
					thinkingBuf.WriteString(ev.Text)
				}
			case llm.SEToolUseStart:
				if recordBodies {
					toolCalls = append(toolCalls, recordedToolStream{id: ev.ToolID, name: ev.ToolName, input: &strings.Builder{}})
				}
			case llm.SEToolInputJSON:
				if recordBodies && len(toolCalls) > 0 {
					toolCalls[len(toolCalls)-1].input.WriteString(ev.Text)
				}
			case llm.SEMessageStart:
				usage.Add(ev.Usage)
			case llm.SEMessageDelta:
				if ev.StopReason != "" {
					stopReason = ev.StopReason
				}
				usage.Add(ev.Usage)
			}
			if !yield(ev, err) {
				return
			}
		}

		// Stream completed normally.
		streamDone = true
		finish(streamErr)
	}
}

// Complete implements the atomic completion path while preserving the same
// usage metering, normalized body recording and raw wire capture as Stream.
func (r *Recorder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx = EnsureRefusalSink(ctx)
	recordBodies := r.enabled == nil || r.enabled()
	start := time.Now()
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	expID := db.ParseExpID(parsedID)
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		taskID = parsedID
	}

	telemetry := r.pg != nil && ContextTelemetryEnabled()
	var (
		metrics  ContextMetrics
		msgsJSON json.RawMessage
	)
	if telemetry {
		metrics, msgsJSON = measureContext(req, recordBodies)
	}

	reqBody := ""
	var capt *Capture
	if recordBodies {
		reqBody = r.serializeRequestWithContext(ctx, req, msgsJSON)
		ctx, capt = NewCaptureWithSpill(ctx, r.effectiveSpillDir())
	}

	msg, stopReason, usage, err := r.inner.Complete(ctx, req)
	status := callStatus(ctx, stopReason, err)
	r.recordUsage(taskID, expID, worker, usage, int(time.Since(start).Milliseconds()), status)
	if telemetry {
		r.recordContext(taskID, worker, metrics, usage, status)
	}
	if recordBodies {
		r.record(ctx, session, taskID, worker, reqBody, capt, start, msg, msg.Text(), thinkingText(msg), usage, stopReason, err, status)
	}
	return msg, stopReason, usage, err
}

type recordedToolStream struct {
	id    string
	name  string
	input *strings.Builder
}

func streamedToolMessage(calls []recordedToolStream) llm.Message {
	if len(calls) == 0 {
		return llm.Message{}
	}
	blocks := make([]llm.ContentBlock, 0, len(calls))
	for _, c := range calls {
		raw := ""
		if c.input != nil {
			raw = strings.TrimSpace(c.input.String())
		}
		if raw == "" || !json.Valid([]byte(raw)) {
			raw = "{}"
		}
		blocks = append(blocks, llm.ContentBlock{
			Type:  llm.BlockToolUse,
			ID:    c.id,
			Name:  c.name,
			Input: json.RawMessage(raw),
		})
	}
	return llm.Message{Role: llm.RoleAssistant, Content: blocks}
}

func thinkingText(msg llm.Message) string {
	var b strings.Builder
	for _, block := range msg.Content {
		if block.Type == llm.BlockThinking && block.Thinking != "" {
			b.WriteString(block.Thinking)
		}
	}
	return b.String()
}

// recordUsage appends one lightweight metering row to llm_usage (no bodies). Skips
// zero-token calls with no model, which carry nothing worth metering.
func (r *Recorder) recordUsage(taskID string, expID int64, worker string, usage llm.Usage, latencyMs int, status string) {
	if r.pg == nil {
		return
	}
	if r.model == "" && usage.InputTokens == 0 && usage.OutputTokens == 0 &&
		usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
		return
	}
	err := r.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID:        taskID,
		ExplorationID: expID,
		Worker:        worker,
		Model:         r.model,
		ProfileName:   r.prof,
		LatencyMs:     latencyMs,
		InputTokens:   usage.InputTokens,
		OutputTokens:  usage.OutputTokens,
		CacheRead:     usage.CacheReadTokens,
		CacheWrite:    usage.CacheWriteTokens,
		Status:        status,
	})
	if err != nil {
		log.Printf("[llmusage] insert: %v", err)
	}
}

func hasToolUse(msg llm.Message) bool {
	for _, block := range msg.Content {
		if block.Type == llm.BlockToolUse {
			return true
		}
	}
	return false
}

func deriveVerifierOutcome(ctx context.Context, response llm.Message, stopReason, status string, streamErr error) string {
	switch {
	case (ctx != nil && ctx.Err() != nil) || errors.Is(streamErr, errStreamAborted) || errors.Is(streamErr, context.Canceled):
		return "aborted"
	case streamErr != nil || status != "ok":
		return "error"
	case hasToolUse(response) || stopReason == "tool_use":
		return "tool_call"
	default:
		return "text"
	}
}

// record persists one LLM call to PostgreSQL before the provider stream returns.
// Keeping the write inside the owning task operation means task deletion can
// drain calls and then remove records without a late async insert recreating one.
func (r *Recorder) record(ctx context.Context, session, taskID, worker, reqBody string, capt *Capture, start time.Time, response llm.Message, text, thinking string, usage llm.Usage, stopReason string, streamErr error, status string) {
	insert := r.insertFn
	if insert == nil {
		if r.pg == nil {
			return
		}
		insert = r.pg.InsertLLMRecord
	}
	latency := int(time.Since(start).Milliseconds())
	errMsg := ""
	if streamErr != nil {
		errMsg = streamErr.Error()
	}

	spills := capt.Spills()
	respBody := serializeResponse(response, text, thinking, usage, stopReason, spills)

	meta, _ := TurnMetadataFrom(ctx)
	intentID := meta.IntentID
	if intentID <= 0 {
		intentID = IntentIDFrom(ctx)
	}
	if intentID <= 0 {
		intentID = parseSessionIntent(session)
	}

	turnIndex := meta.TurnIndex
	parentRecordID := meta.ParentRecordID
	if session != "" {
		r.turnMu.Lock()
		if r.turns == nil {
			r.turns = make(map[string]sessionTurnState)
		}
		st := r.turns[session]
		if turnIndex <= 0 {
			st.turnIndex++
			turnIndex = st.turnIndex
		} else if turnIndex > st.turnIndex {
			st.turnIndex = turnIndex
		}
		if parentRecordID <= 0 {
			parentRecordID = st.lastRecordID
		}
		r.turns[session] = st
		r.turnMu.Unlock()
	}

	verifierOutcome := strings.TrimSpace(meta.VerifierOutcome)
	if verifierOutcome == "" {
		verifierOutcome = deriveVerifierOutcome(ctx, response, stopReason, status, streamErr)
	}

	rec := &db.LLMRecord{
		SessionID:    session,
		TaskID:       taskID,
		Worker:       worker,
		Model:        r.model,
		ProfileName:  r.prof,
		LatencyMs:    latency,
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		CacheRead:    usage.CacheReadTokens,
		CacheWrite:   usage.CacheWriteTokens,
		Status:       status,
		Error:        errMsg,
		RequestBody:  reqBody,
		ResponseBody: string(respBody),
		// Raw wire bodies; empty when the transport did not fill the Capture
		// (e.g. a provider dialing through a client without the capture hook, or
		// a call that failed before any HTTP request went out).
		RawRequest:      capt.RawRequest(),
		RawResponse:     capt.RawResponse(),
		IntentID:        intentID,
		TurnIndex:       turnIndex,
		ParentRecordID:  parentRecordID,
		VerifierOutcome: verifierOutcome,
	}

	if err := insert(rec); err != nil {
		log.Printf("[llmrec] insert: %v", err)
		return
	}
	if rec.ID > 0 && session != "" {
		r.turnMu.Lock()
		st := r.turns[session]
		st.lastRecordID = rec.ID
		r.turns[session] = st
		r.turnMu.Unlock()
	}
}

func serializeResponse(response llm.Message, text, thinking string, usage llm.Usage, stopReason string, spills []SpillRef) []byte {
	resp := map[string]any{
		"text":        text,
		"stop_reason": stopReason,
		"usage": map[string]int{
			"input_tokens":       usage.InputTokens,
			"output_tokens":      usage.OutputTokens,
			"cache_read_tokens":  usage.CacheReadTokens,
			"cache_write_tokens": usage.CacheWriteTokens,
		},
	}
	if thinking != "" {
		resp["thinking"] = thinking
	}
	var toolCalls []map[string]any
	for _, block := range response.Content {
		if block.Type == llm.BlockToolUse {
			var inputVal any = map[string]any{}
			if len(block.Input) > 0 && json.Valid(block.Input) {
				inputVal = json.RawMessage(block.Input)
			}
			toolCalls = append(toolCalls, map[string]any{
				"id":    block.ID,
				"name":  block.Name,
				"input": inputVal,
			})
			continue
		}
		if block.Type != "provider_state" || len(block.Input) == 0 {
			continue
		}
		if _, exists := resp["provider_state"]; exists {
			continue
		}
		if json.Valid(block.Input) {
			resp["provider_state"] = json.RawMessage(block.Input)
		} else {
			resp["provider_state"] = string(block.Input)
		}
	}
	if len(toolCalls) > 0 {
		resp["tool_calls"] = toolCalls
	}
	if len(spills) > 0 {
		resp["capture_spills"] = spills
	}
	body, _ := json.Marshal(resp)
	return body
}

func (r *Recorder) serializeRequestWithContext(ctx context.Context, req llm.CompletionRequest, msgsJSON json.RawMessage) string {
	var messages any = req.Messages
	if len(msgsJSON) > 0 {
		messages = msgsJSON
	}
	m := map[string]any{
		"system":     req.System,
		"messages":   messages,
		"max_tokens": req.MaxTokens,
	}
	if handoff, ok := HandoffMetadataFrom(ctx); ok && handoff.ToModel != "" {
		m["handoff"] = handoff
	}
	// Record the thinking parameters actually sent in this call. The type uses the "effective value": the per-request override req.Thinking takes precedence
	// over the config-level thinkingType (consistent with the decision in norma buildBody, e.g. a compaction summary will
	// force disabled). effort has no per-request override, so the config value is used directly. If both are empty, the thinking field is not written.
	effType := r.thinkingType
	if req.Thinking != "" {
		effType = req.Thinking
	}
	if effType != "" || r.reasoningEffort != "" {
		m["thinking"] = map[string]string{"type": effType, "effort": r.reasoningEffort}
	}
	if len(req.Tools) > 0 {
		// Store tool names only (full schemas are huge).
		names := make([]string, len(req.Tools))
		for i, t := range req.Tools {
			names[i] = t.Name
		}
		m["tools"] = names
		m["tools_count"] = len(req.Tools)
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if len(req.Stop) > 0 {
		m["stop"] = req.Stop
	}
	b, _ := json.Marshal(m)
	return string(b)
}
