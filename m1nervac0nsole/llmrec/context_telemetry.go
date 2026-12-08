package llmrec

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"os"
	"strings"

	"github.com/structuredstanza/norma/llm"
)

// ContextTelemetryEnv switches per-call context size telemetry into llm_context.
//
// ON by default (upstream #256): one row per model call with byte sizes, counts,
// and token/cache usage only — no prompt, tool, or message content is stored.
// Cost is one small INSERT per call. Explicit off switch:
// M1NERVAC0NSOLE_CONTEXT_TELEMETRY=0|false|off|no.
const ContextTelemetryEnv = "M1NERVAC0NSOLE_CONTEXT_TELEMETRY"

// ContextTelemetryEnabled reports whether context telemetry is on. Default true;
// only an explicit falsy value (0, false, off, no; case-insensitive) turns it off.
func ContextTelemetryEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(ContextTelemetryEnv))) {
	case "0", "false", "off", "no":
		return false
	}
	return true
}

// ContextMetrics holds size-only measurements of an assembled CompletionRequest
// as it leaves for the provider. Never retains any prompt, tool, or message
// content.
type ContextMetrics struct {
	ToolCount              int
	MessageCount           int
	SystemStaticBytes      int64
	SystemDynamicBytes     int64
	ToolsBytes             int64
	MessagesUserBytes      int64
	MessagesAssistantBytes int64
	MessagesOtherBytes     int64
	ToolResultBytes        int64
	LastMessageBytes       int64
}

type countingWriter struct{ n int64 }

func (w *countingWriter) Write(p []byte) (int, error) {
	w.n += int64(len(p))
	return len(p), nil
}

func encodedJSONBytes(enc *json.Encoder, cw *countingWriter, v any) int64 {
	cw.n = 0
	if err := enc.Encode(v); err != nil || cw.n == 0 {
		return 0
	}
	return cw.n - 1 // Encode appends one trailing newline.
}

// MeasureContext computes deterministic byte sizes and counts for req without
// retaining any content. System is split at DynamicBoundary into the cacheable
// static prefix and the per-request dynamic tail; each side is measured the way
// norma joins the segments (trim, drop empties, join with "\n\n").
func MeasureContext(req llm.CompletionRequest) ContextMetrics {
	m, _ := measureContext(req, false)
	return m
}

// measureContext computes ContextMetrics via streaming JSON encoders so large
// requests never allocate throwaway json.Marshal buffers. When captureMessages
// is true and req.Messages is non-empty, it also returns the encoded JSON array
// for req.Messages so serializeRequestWithContext can reuse it without
// re-marshaling the conversation history.
func measureContext(req llm.CompletionRequest, captureMessages bool) (ContextMetrics, json.RawMessage) {
	var m ContextMetrics

	if len(req.System) > 0 {
		if req.DynamicBoundary > 0 {
			b := min(req.DynamicBoundary, len(req.System))
			m.SystemStaticBytes = joinedSegmentBytes(req.System[:b])
			m.SystemDynamicBytes = joinedSegmentBytes(req.System[b:])
		} else {
			m.SystemStaticBytes = joinedSegmentBytes(req.System)
		}
	}

	var cw countingWriter
	cwEnc := json.NewEncoder(&cw)

	m.ToolCount = len(req.Tools)
	if len(req.Tools) > 0 {
		m.ToolsBytes = encodedJSONBytes(cwEnc, &cw, req.Tools)
	}

	m.MessageCount = len(req.Messages)
	var msgBuf bytes.Buffer
	var bufEnc *json.Encoder
	if captureMessages && len(req.Messages) > 0 {
		bufEnc = json.NewEncoder(&msgBuf)
		msgBuf.WriteByte('[')
	}

	for i, msg := range req.Messages {
		var msgBytes int64
		if bufEnc != nil {
			if i > 0 {
				msgBuf.WriteByte(',')
			}
			start := msgBuf.Len()
			if err := bufEnc.Encode(msg); err == nil && msgBuf.Len() > start {
				msgBuf.Truncate(msgBuf.Len() - 1) // strip Encode's trailing '\n'
				msgBytes = int64(msgBuf.Len() - start)
			}
		} else {
			msgBytes = encodedJSONBytes(cwEnc, &cw, msg)
		}
		switch msg.Role {
		case llm.RoleUser:
			m.MessagesUserBytes += msgBytes
		case llm.RoleAssistant:
			m.MessagesAssistantBytes += msgBytes
		default:
			m.MessagesOtherBytes += msgBytes
		}
		if i == len(req.Messages)-1 {
			m.LastMessageBytes = msgBytes
		}
		for _, blk := range msg.Content {
			if blk.Type == llm.BlockToolResult {
				m.ToolResultBytes += encodedJSONBytes(cwEnc, &cw, blk)
			}
		}
	}

	if bufEnc != nil {
		msgBuf.WriteByte(']')
		return m, json.RawMessage(msgBuf.Bytes())
	}
	return m, nil
}

// Keep io referenced in case countingWriter needs io.Writer checks.
var _ io.Writer = (*countingWriter)(nil)

// joinedSegmentBytes returns the byte length of segs after trimming whitespace
// from each segment, dropping empty segments, and joining the remaining ones
// with "\n\n" — matching norma's llm.joinSystem without allocating a joined
// string.
func joinedSegmentBytes(segs []string) int64 {
	var total int64
	nonEmpty := 0
	for _, s := range segs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if nonEmpty > 0 {
			total += 2 // "\n\n"
		}
		total += int64(len(s))
		nonEmpty++
	}
	return total
}

// recordContext appends one row to llm_context when r.pg is configured.
// Best-effort: logs and continues on error so telemetry never disrupts calls.
func (r *Recorder) recordContext(taskID, worker string, m ContextMetrics, usage llm.Usage, status string) {
	if r.pg == nil {
		return
	}
	_, err := r.pg.Exec(`
INSERT INTO llm_context(task_id, worker, model, profile, tool_count, message_count,
    system_static_bytes, system_dynamic_bytes, tools_bytes,
    messages_user_bytes, messages_assistant_bytes, messages_other_bytes,
    tool_result_bytes, last_message_bytes,
    input_tokens, output_tokens, cache_read, cache_write, status)
VALUES (NULLIF($1,''),NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,NULLIF($19,''))`,
		taskID, worker, r.model, r.prof,
		m.ToolCount, m.MessageCount, m.SystemStaticBytes, m.SystemDynamicBytes, m.ToolsBytes,
		m.MessagesUserBytes, m.MessagesAssistantBytes, m.MessagesOtherBytes,
		m.ToolResultBytes, m.LastMessageBytes,
		usage.InputTokens, usage.OutputTokens, usage.CacheReadTokens, usage.CacheWriteTokens, status)
	if err != nil {
		log.Printf("[llmcontext] insert: %v", err)
	}
}
