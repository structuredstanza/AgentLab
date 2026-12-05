package llmrec

import (
	"encoding/json"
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

// MeasureContext computes deterministic byte sizes and counts for req without
// retaining any content. System is split at DynamicBoundary into the cacheable
// static prefix and the per-request dynamic tail; each side is measured the way
// norma joins the segments (trim, drop empties, join with "\n\n").
func MeasureContext(req llm.CompletionRequest) ContextMetrics {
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

	m.ToolCount = len(req.Tools)
	if len(req.Tools) > 0 {
		if b, err := json.Marshal(req.Tools); err == nil {
			m.ToolsBytes = int64(len(b))
		}
	}

	m.MessageCount = len(req.Messages)
	for i, msg := range req.Messages {
		var msgBytes int64
		if b, err := json.Marshal(msg); err == nil {
			msgBytes = int64(len(b))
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
				if b, err := json.Marshal(blk); err == nil {
					m.ToolResultBytes += int64(len(b))
				}
			}
		}
	}

	return m
}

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
