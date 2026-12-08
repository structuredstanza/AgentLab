package traffic

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/structuredstanza/norma/permission"
	actool "github.com/structuredstanza/norma/tool"
)

// Stream direction filtering for WebSocket transcripts. The recorder stores a
// transcript as one JSON object per line (wsTranscriptHeader first, then frame
// and close rows carrying their proxy-arrival seq); a direction filter keeps the
// meta row plus one direction's rows without renumbering anything.

// ErrBadStreamDirection is returned for a direction other than "", "c2s" or
// "s2c".
var ErrBadStreamDirection = errors.New(`direction must be "c2s", "s2c" or empty`)

// StreamMessage is one transcript row. Kind is "meta", "frame" or "close".
type StreamMessage struct {
	Seq       int64    `json:"seq"`
	TS        int64    `json:"ts_ns"`
	Direction string   `json:"direction"`
	Kind      string   `json:"kind"`
	Type      string   `json:"type,omitempty"`
	Size      int      `json:"size"`
	Data      []byte   `json:"data,omitempty"`
	Close     *wsClose `json:"close,omitempty"`
}

// StreamMessages returns one page of a WebSocket exchange's transcript,
// restricted to direction ("", "c2s" or "s2c"). The transcript's meta row is
// always kept in the filtered set, and frame seq values are those the recorder
// assigned, never renumbered.
func (t *Traffic) StreamMessages(exchangeID, direction string, offset, limit int) ([]StreamMessage, int, error) {
	if direction != "" && direction != "c2s" && direction != "s2c" {
		return nil, 0, ErrBadStreamDirection
	}
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 {
		limit = 100
	} else if limit > 1000 {
		limit = 1000
	}
	body, err := t.streamTranscript(exchangeID)
	if err != nil {
		return nil, 0, err
	}
	lines := strings.Split(strings.TrimRight(string(body), "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return nil, 0, fmt.Errorf("exchange %s has no stream transcript", exchangeID)
	}
	filtered := make([]StreamMessage, 0, len(lines))
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if i == 0 {
			var meta map[string]any
			if json.Unmarshal([]byte(line), &meta) == nil && meta["kind"] == "ws-transcript" {
				filtered = append(filtered, StreamMessage{Kind: "meta", Direction: "meta", Data: []byte(line)})
				continue
			}
		}
		var row struct {
			Seq   int64    `json:"seq"`
			TS    int64    `json:"ts_ns"`
			Dir   string   `json:"dir"`
			Type  string   `json:"type"`
			Len   int      `json:"len"`
			Data  []byte   `json:"data"`
			Close *wsClose `json:"close"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		if direction != "" && row.Dir != direction {
			continue
		}
		msg := StreamMessage{Seq: row.Seq, TS: row.TS, Direction: row.Dir, Size: row.Len, Data: row.Data, Close: row.Close}
		switch {
		case row.Close != nil:
			msg.Kind = "close"
		case row.Type != "":
			msg.Kind = "frame"
			msg.Type = row.Type
		default:
			msg.Kind = "frame"
		}
		filtered = append(filtered, msg)
	}
	total := len(filtered)
	if offset >= total {
		return nil, total, nil
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return filtered[offset:end], total, nil
}

// streamTranscript reads the complete stored WebSocket transcript, preferring
// the spilled blob over its inline preview.
//
// shortcut: a transcript is read whole (the recorder keeps one file per flow),
// not paged at the SQL level; upgrade if single transcripts routinely exceed
// memory.
func (t *Traffic) streamTranscript(exchangeID string) ([]byte, error) {
	var contentType string
	var body []byte
	var blob sql.NullString
	var hasBody bool
	err := t.db.QueryRow(`SELECT e.content_type,b.resp_body,b.resp_blob,b.id IS NOT NULL
FROM exchanges e LEFT JOIN exchange_bodies b ON b.id=e.id WHERE e.id=?`, exchangeID).
		Scan(&contentType, &body, &blob, &hasBody)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("exchange %s not found", exchangeID)
		}
		return nil, err
	}
	if !hasBody {
		return nil, sql.ErrNoRows
	}
	if blob.Valid && blob.String != "" {
		body, err = t.readBlob(blob.String)
		if err != nil {
			return nil, err
		}
	}
	// A 101 upgrade often carries no Content-Type, so the transcript's own magic
	// line decides, not the header.
	if !strings.HasPrefix(contentType, wsTranscriptType) && !bytes.HasPrefix(body, []byte(strings.TrimSuffix(wsTranscriptHeader, "\n"))) {
		return nil, fmt.Errorf("exchange %s is not a WebSocket exchange", exchangeID)
	}
	return body, nil
}

// messagesTool exposes the direction filter to work agents.
func (t *Traffic) messagesTool() actool.CoreTool {
	allow := func(context.Context, json.RawMessage, permission.Context) permission.Decision {
		return permission.Allowed()
	}
	ro := func(json.RawMessage) bool { return true }
	return actool.Build(actool.Spec{
		Name:        "traffic_messages",
		Description: "List a recorded WebSocket exchange's messages, optionally one direction only. Use traffic_search to find the exchange id first. direction c2s is client-to-server, s2c server-to-client, empty for both. The meta row and the recorder's seq values are preserved.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":        map[string]any{"type": "string", "description": "WebSocket exchange id from traffic_search"},
				"direction": map[string]any{"type": "string", "enum": []string{"", "c2s", "s2c"}, "description": "c2s, s2c, or empty for both"},
				"offset":    map[string]any{"type": "integer", "description": "starting row, default 0"},
				"limit":     map[string]any{"type": "integer", "description": "rows per page, default 100, max 1000"},
			},
			"required": []any{"id"},
		},
		ReadOnly:    ro,
		Permissions: allow,
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var a struct {
				ID        string `json:"id"`
				Direction string `json:"direction"`
				Offset    int    `json:"offset"`
				Limit     int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.ID) == "" {
				return actool.Errorf("id is required (a WebSocket exchange id from traffic_search)"), nil
			}
			rows, total, err := t.StreamMessages(a.ID, a.Direction, a.Offset, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := map[string]any{"messages": rows, "total": total}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		},
	})
}
