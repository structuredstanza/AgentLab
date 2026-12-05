package llmrec

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/norma/llm"
	"github.com/structuredstanza/norma/transcript"
)

// DDL applied by the parent migration; the isolated test database may not have it.
const llmContextTestSchema = `
CREATE TABLE IF NOT EXISTS llm_context (
    id                       BIGSERIAL PRIMARY KEY,
    ts                       TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id                  TEXT,
    worker                   TEXT,
    model                    TEXT,
    profile                  TEXT,
    tool_count               INTEGER NOT NULL DEFAULT 0,
    message_count            INTEGER NOT NULL DEFAULT 0,
    system_static_bytes      BIGINT NOT NULL DEFAULT 0,
    system_dynamic_bytes     BIGINT NOT NULL DEFAULT 0,
    tools_bytes              BIGINT NOT NULL DEFAULT 0,
    messages_user_bytes      BIGINT NOT NULL DEFAULT 0,
    messages_assistant_bytes BIGINT NOT NULL DEFAULT 0,
    messages_other_bytes     BIGINT NOT NULL DEFAULT 0,
    tool_result_bytes        BIGINT NOT NULL DEFAULT 0,
    last_message_bytes       BIGINT NOT NULL DEFAULT 0,
    input_tokens             INTEGER NOT NULL DEFAULT 0,
    output_tokens            INTEGER NOT NULL DEFAULT 0,
    cache_read               INTEGER NOT NULL DEFAULT 0,
    cache_write              INTEGER NOT NULL DEFAULT 0,
    status                   TEXT NOT NULL DEFAULT 'ok'
)`

// The cache-prefix split is measured on the exact segment join norma uses.
func TestMeasureContextSplitsAtDynamicBoundary(t *testing.T) {
	req := llm.CompletionRequest{
		System:          []string{"  static rules  ", "", "now: 12:00"},
		DynamicBoundary: 2,
		Tools:           []llm.ToolSchema{{Name: "Bash", Description: "run a command"}},
		Messages: []llm.Message{
			llm.UserText("hello"),
			{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.ToolResultText("t1", "out", false)}},
		},
	}
	m := MeasureContext(req)
	if m.SystemStaticBytes != int64(len("static rules")) {
		t.Fatalf("static bytes = %d, want %d", m.SystemStaticBytes, len("static rules"))
	}
	if m.SystemDynamicBytes != int64(len("now: 12:00")) {
		t.Fatalf("dynamic bytes = %d, want %d", m.SystemDynamicBytes, len("now: 12:00"))
	}
	if m.ToolCount != 1 || m.ToolsBytes == 0 {
		t.Fatalf("tools = %d/%d bytes", m.ToolCount, m.ToolsBytes)
	}
	if m.MessageCount != 2 || m.LastMessageBytes == 0 {
		t.Fatalf("messages = %d (last %d bytes)", m.MessageCount, m.LastMessageBytes)
	}
	if m.ToolResultBytes == 0 {
		t.Fatal("tool_result subset not measured")
	}

	noBoundary := MeasureContext(llm.CompletionRequest{System: []string{"a", "b"}})
	if noBoundary.SystemStaticBytes != int64(len("a\n\nb")) || noBoundary.SystemDynamicBytes != 0 {
		t.Fatalf("no-boundary split = %d/%d", noBoundary.SystemStaticBytes, noBoundary.SystemDynamicBytes)
	}
}

// Telemetry writes one size-only row per call and leaves the response untouched;
// the explicit off switch writes nothing.
func TestContextTelemetryRecordsWithoutChangingResponses(t *testing.T) {
	dsn := os.Getenv("M1NERVAC0NSOLE_PG_DSN")
	if dsn == "" {
		t.Skip("requires isolated M1NERVAC0NSOLE_PG_DSN")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	if err := pg.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(llmContextTestSchema); err != nil {
		t.Fatal(err)
	}
	profile := "ctx-telemetry-" + uuid.NewString()
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_context WHERE profile=$1`, profile) })
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_usage WHERE profile_name=$1`, profile) })

	ctx := transcript.WithSessionID(context.Background(), "exp41-worker")
	ctx = WithTaskID(ctx, "41")
	recorder := Wrap(meteredStreamProvider{}, pg, "fixture-model", profile, "", "", func() bool { return false })
	req := llm.CompletionRequest{
		System:          []string{"invariant guidance", "current intent"},
		DynamicBoundary: 1,
		Messages:        []llm.Message{llm.UserText("do the thing")},
	}

	var events []llm.StreamEvent
	for ev, err := range recorder.Stream(ctx, req) {
		if err != nil {
			t.Fatal(err)
		}
		events = append(events, ev)
	}
	if len(events) == 0 || events[0].Usage.InputTokens != 23 {
		t.Fatalf("stream response altered: %+v", events)
	}
	var (
		static, dynamic, in, out, read, write, toolCount int64
		worker, status, taskID, model                    string
	)
	if err := pg.QueryRow(`SELECT system_static_bytes, system_dynamic_bytes, input_tokens, output_tokens, cache_read, cache_write, tool_count, worker, status, task_id, model
FROM llm_context WHERE profile=$1`, profile).Scan(&static, &dynamic, &in, &out, &read, &write, &toolCount, &worker, &status, &taskID, &model); err != nil {
		t.Fatalf("telemetry row missing: %v", err)
	}
	if static != int64(len("invariant guidance")) || dynamic != int64(len("current intent")) {
		t.Fatalf("system split = %d/%d", static, dynamic)
	}
	if in != 23 || out != 5 || worker != "worker" || status != "ok" || taskID != "41" || model != "fixture-model" {
		t.Fatalf("telemetry row = in=%d out=%d worker=%q status=%q task=%q model=%q", in, out, worker, status, taskID, model)
	}

	// Explicit off switch: Complete still works, nothing new is recorded.
	t.Setenv(ContextTelemetryEnv, "off")
	msg, stopReason, usage, err := recorder.Complete(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Text() != "answer" || stopReason != "stop" || usage.InputTokens != 7 {
		t.Fatalf("complete response altered: %q %q %+v", msg.Text(), stopReason, usage)
	}
	var count int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM llm_context WHERE profile=$1`, profile).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("flag-off wrote %d extra telemetry rows, want 0", count-1)
	}
}
