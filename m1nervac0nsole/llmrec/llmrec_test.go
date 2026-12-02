package llmrec

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/norma/llm"
	"github.com/structuredstanza/norma/transcript"
)

type completeProvider struct{}

func (completeProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (completeProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return llm.Message{
		Role: llm.RoleAssistant,
		Content: []llm.ContentBlock{
			{Type: llm.BlockThinking, Thinking: "reasoning"},
			llm.TextBlock("answer"),
		},
	}, "stop", llm.Usage{InputTokens: 7, OutputTokens: 3}, nil
}

func TestTaskIDContextUsesExplicitRegistryID(t *testing.T) {
	ctx := WithTaskID(context.Background(), " 42 ")
	if got := TaskIDFrom(ctx); got != "42" {
		t.Fatalf("TaskIDFrom()=%q want 42", got)
	}
	if got := TaskIDFrom(WithTaskID(ctx, "   ")); got != "42" {
		t.Fatalf("blank task id should preserve parent context, got %q", got)
	}
	if got := TaskIDFrom(nil); got != "" {
		t.Fatalf("nil context returned %q", got)
	}
}

func TestParseSessionFallbackIsExplorationScoped(t *testing.T) {
	taskID, worker := parseSession("exp12-worker-i99")
	if taskID != "12" || worker != "worker" {
		t.Fatalf("parseSession()=(%q,%q)", taskID, worker)
	}
	if taskID, worker := parseSession("not-a-task"); taskID != "" || worker != "" {
		t.Fatalf("unexpected non-session parse: (%q,%q)", taskID, worker)
	}
}

func TestCompleteForwardsAtomicResponse(t *testing.T) {
	recorder := Wrap(completeProvider{}, nil, "model", "profile", "", "", func() bool { return false })
	msg, stopReason, usage, err := recorder.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if got := msg.Text(); got != "answer" {
		t.Fatalf("Complete() text=%q want answer", got)
	}
	if stopReason != "stop" {
		t.Fatalf("Complete() stop reason=%q want stop", stopReason)
	}
	if usage.InputTokens != 7 || usage.OutputTokens != 3 {
		t.Fatalf("Complete() usage=%+v", usage)
	}
}

type meteredStreamProvider struct{ completeProvider }

func (meteredStreamProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if !yield(llm.StreamEvent{Type: llm.SEMessageStart, Usage: llm.Usage{InputTokens: 23}}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, Usage: llm.Usage{OutputTokens: 5}}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestSideUsageRecordedOnceOnConsumerCancellation(t *testing.T) {
	dsn := os.Getenv("M1NERVAC0NSOLE_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated M1NERVAC0NSOLE_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	// llm_usage is not included in db.Open's default schema and is created only through EnsureLLMUsageTable
	// by EnsureLLMUsageTable (in production, server/manager.go calls it). When this test runs alone
	// against an isolated empty database, do not rely on another package to have created the table
	// first in the same database, so the table's existence is ensured directly here.
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for _, early := range []bool{false, true} {
		profile := "btw-metering-" + uuid.NewString()
		ctx, cancel := context.WithCancel(transcript.WithSessionID(t.Context(), "exp0-btw-test"))
		recorder := Wrap(meteredStreamProvider{}, pg, "fixture", profile, "", "", func() bool { return false })
		for event, err := range recorder.Stream(ctx, llm.CompletionRequest{}) {
			if err != nil {
				t.Fatal(err)
			}
			if early && event.Type == llm.SEMessageDelta {
				cancel()
				break // Consumer exits before the provider can return a cancellation event.
			}
		}
		cancel()
		var count, input, output int
		var worker, status string
		err = pg.QueryRow(`SELECT count(*),max(input_tokens),max(output_tokens),max(worker),max(status)
FROM llm_usage WHERE profile_name=$1`, profile).Scan(&count, &input, &output, &worker, &status)
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile)
		if err != nil {
			t.Fatal(err)
		}
		wantStatus := "ok"
		if early {
			wantStatus = "error"
		}
		if count != 1 || input != 23 || output != 5 || worker != "btw" || status != wantStatus {
			t.Fatalf("early=%v: count=%d usage=%d/%d worker=%q status=%q", early, count, input, output, worker, status)
		}
	}
}

func TestCompleteWithNilPGAndRecordingEnabledDoesNotPanic(t *testing.T) {
	recorder := Wrap(completeProvider{}, nil, "model", "profile", "", "", nil)
	msg, stopReason, _, err := recorder.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil {
		t.Fatalf("Complete() error: %v", err)
	}
	if msg.Text() != "answer" || stopReason != "stop" {
		t.Fatalf("unexpected Complete() output: text=%q stop=%q", msg.Text(), stopReason)
	}
}

func TestStreamToolCallsAndWakeTupleHelpers(t *testing.T) {
	if got := parseSessionIntent("exp12-worker-i99"); got != 99 {
		t.Fatalf("parseSessionIntent()=%d want 99", got)
	}
	if got := parseSessionIntent("exp12-worker-i42-r3"); got != 42 {
		t.Fatalf("parseSessionIntent(retry)=%d want 42", got)
	}
	if got := parseSessionIntent("exp12-planner"); got != 0 {
		t.Fatalf("parseSessionIntent(planner)=%d want 0", got)
	}

	ctx := WithIntentID(context.Background(), 77)
	if IntentIDFrom(ctx) != 77 {
		t.Fatalf("IntentIDFrom()=%d want 77", IntentIDFrom(ctx))
	}
	ctx = WithTurnMetadata(ctx, TurnMetadata{IntentID: 77, TurnIndex: 2, ParentRecordID: 15, VerifierOutcome: "yield_fact"})
	meta, ok := TurnMetadataFrom(ctx)
	if !ok || meta.TurnIndex != 2 || meta.ParentRecordID != 15 || meta.VerifierOutcome != "yield_fact" {
		t.Fatalf("TurnMetadataFrom()=(%+v, %v)", meta, ok)
	}

	var sb strings.Builder
	sb.WriteString(`{"cmd":"id"}`)
	msg := streamedToolMessage([]recordedToolStream{
		{id: "tu_1", name: "bash", input: &sb},
	})
	raw := serializeResponse(msg, "hi", "think", llm.Usage{InputTokens: 3, OutputTokens: 2}, "tool_use", nil)
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	calls, ok := decoded["tool_calls"].([]any)
	if !ok || len(calls) != 1 {
		t.Fatalf("tool_calls missing from response_body: %s", raw)
	}
}

type scriptedStreamProvider struct {
	streamFn   func(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error]
	completeFn func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error)
}

func (p scriptedStreamProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	if p.streamFn != nil {
		return p.streamFn(ctx, req)
	}
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p scriptedStreamProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if p.completeFn != nil {
		return p.completeFn(ctx, req)
	}
	return completeProvider{}.Complete(ctx, req)
}

func TestRecorderChainsSessionTurnsAndDerivesVerifierOutcome(t *testing.T) {
	mode := "tool"
	prov := scriptedStreamProvider{
		streamFn: func(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
			return func(yield func(llm.StreamEvent, error) bool) {
				switch mode {
				case "tool":
					if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: "tu_1", ToolName: "bash"}, nil) {
						return
					}
					if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: `{"cmd":"id"}`}, nil) {
						return
					}
					if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "tool_use"}, nil) {
						return
					}
					yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
				case "error":
					yield(llm.StreamEvent{}, errors.New("upstream 502"))
				case "abort":
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "partial"}, nil) {
						return
					}
					yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
				case "text":
					if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
						return
					}
					if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
						return
					}
					yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
				}
			}
		},
	}

	var records []*db.LLMRecord
	var nextID int64 = 100
	rec := Wrap(prov, nil, "m", "prof", "", "", nil)
	rec.insertFn = func(r *db.LLMRecord) error {
		nextID++
		r.ID = nextID
		cp := *r
		records = append(records, &cp)
		return nil
	}

	// Turn 1: Stream tool call on session A with explicit WithIntentID(55).
	ctxA := WithIntentID(transcript.WithSessionID(context.Background(), "exp3-worker-i12"), 55)
	for _, err := range rec.Stream(ctxA, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("turn 1 stream: %v", err)
		}
	}

	// Turn 2: Complete plain text on session A, chains parent_record_id = 101.
	if _, _, _, err := rec.Complete(ctxA, llm.CompletionRequest{}); err != nil {
		t.Fatalf("turn 2 complete: %v", err)
	}

	// Turn 3: Stream provider error on session A, chains parent_record_id = 102.
	mode = "error"
	for _, err := range rec.Stream(ctxA, llm.CompletionRequest{}) {
		if err == nil {
			t.Fatal("expected stream error on turn 3")
		}
	}

	// Turn 4: Consumer aborts stream early without cancelling ctx.
	mode = "abort"
	for ev, err := range rec.Stream(ctxA, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("turn 4 stream: %v", err)
		}
		if ev.Type == llm.SETextDelta {
			break
		}
	}

	// Turn 5: Explicit TurnMetadata overrides turn_index, parent_record_id, verifier_outcome.
	mode = "text"
	ctxOverride := WithTurnMetadata(ctxA, TurnMetadata{
		IntentID:        88,
		TurnIndex:       9,
		ParentRecordID:  42,
		VerifierOutcome: "yield_fact",
	})
	for _, err := range rec.Stream(ctxOverride, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("turn 5 stream: %v", err)
		}
	}

	// Turn 6 on session B (separate session, falls back to parseSessionIntent = 19).
	ctxB := transcript.WithSessionID(context.Background(), "exp3-worker-i19")
	for _, err := range rec.Stream(ctxB, llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("session B stream: %v", err)
		}
	}

	if len(records) != 6 {
		t.Fatalf("recorded %d rows, want 6", len(records))
	}
	want := []struct {
		intentID int64
		turn     int
		parent   int64
		outcome  string
	}{
		{intentID: 55, turn: 1, parent: 0, outcome: "tool_call"},
		{intentID: 55, turn: 2, parent: 101, outcome: "text"},
		{intentID: 55, turn: 3, parent: 102, outcome: "error"},
		{intentID: 55, turn: 4, parent: 103, outcome: "aborted"},
		{intentID: 88, turn: 9, parent: 42, outcome: "yield_fact"},
		{intentID: 19, turn: 1, parent: 0, outcome: "text"},
	}
	for i, w := range want {
		got := records[i]
		if got.IntentID != w.intentID || got.TurnIndex != w.turn || got.ParentRecordID != w.parent || got.VerifierOutcome != w.outcome {
			t.Errorf("record[%d]=(intent=%d turn=%d parent=%d outcome=%q), want (intent=%d turn=%d parent=%d outcome=%q)",
				i, got.IntentID, got.TurnIndex, got.ParentRecordID, got.VerifierOutcome,
				w.intentID, w.turn, w.parent, w.outcome)
		}
	}
}

func TestRecorderDBChainingAndInsertID(t *testing.T) {
	dsn := os.Getenv("M1NERVAC0NSOLE_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated M1NERVAC0NSOLE_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	session := "exp0-worker-i9001-" + uuid.NewString()
	defer func() {
		_, _ = pg.Exec(`DELETE FROM llm_records WHERE session_id=$1`, session)
	}()

	rec := Wrap(completeProvider{}, pg, "fixture", "wake-chain-test", "", "", nil)
	ctx := WithIntentID(transcript.WithSessionID(t.Context(), session), 9001)
	if _, _, _, err := rec.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := rec.Complete(ctx, llm.CompletionRequest{}); err != nil {
		t.Fatal(err)
	}

	rows, err := pg.Query(`SELECT id, COALESCE(intent_id,0), COALESCE(turn_index,0), COALESCE(parent_record_id,0), COALESCE(verifier_outcome,'')
FROM llm_records WHERE session_id=$1 ORDER BY id ASC`, session)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()

	type row struct {
		id, intent, parent int64
		turn               int
		outcome            string
	}
	var got []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.intent, &r.turn, &r.parent, &r.outcome); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d rows, want 2", len(got))
	}
	if got[0].id <= 0 || got[0].intent != 9001 || got[0].turn != 1 || got[0].parent != 0 || got[0].outcome != "text" {
		t.Fatalf("first row = %+v", got[0])
	}
	if got[1].intent != 9001 || got[1].turn != 2 || got[1].parent != got[0].id || got[1].outcome != "text" {
		t.Fatalf("second row = %+v (first id=%d)", got[1], got[0].id)
	}
}
