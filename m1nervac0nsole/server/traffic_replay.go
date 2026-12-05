package server

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/netpolicy"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/traffic"
)

// replayTraffic sends one recorded request again through the recorder, which
// forwards it through the gateway under the given task's netpolicy session.
// There is no direct path: a task (and therefore a session) is required, and the
// destination is judged before anything is sent.
func (s *Server) replayTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	var req struct {
		ID     string `json:"id"`
		TaskID int64  `json:"task_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if req.ID == "" {
		writeErr(w, http.StatusBadRequest, "missing id")
		return
	}
	if req.TaskID <= 0 {
		writeErr(w, http.StatusBadRequest, "task_id is required: replay runs under the task's netpolicy session and never dials directly")
		return
	}
	rawURL, err := tr.ExchangeURL(req.ID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, "exchange not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	dest, refusal := researchDestination(rawURL)
	if refusal != "" {
		writeErr(w, http.StatusBadRequest, refusal)
		return
	}
	sess, err := s.session(r.Context(), netpolicy.CallerChat, req.TaskID, 0, netpolicy.PurposeTesting)
	if err != nil {
		writeErr(w, http.StatusForbidden, "no session for this task: "+err.Error())
		return
	}
	if dec := netpolicy.NewAuthorizer(s.m.pg).Authorize(r.Context(), sess, dest); !dec.Allow {
		writeErr(w, http.StatusForbidden, "destination is outside the task scope: "+dec.Reason)
		return
	}
	proxyURL := s.m.ToolProxyURL(sess)
	if proxyURL == "" {
		writeErr(w, http.StatusServiceUnavailable, "replay requires the recording gateway; enable traffic capture")
		return
	}
	res, err := tr.ReplayRecorded(r.Context(), req.ID, proxyURL)
	switch {
	case errors.Is(err, traffic.ErrReplayNoSession):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	case errors.Is(err, traffic.ErrReplayPreview), errors.Is(err, traffic.ErrReplayTooLarge), errors.Is(err, traffic.ErrReplayInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      res.Status,
		"headers":     res.Headers,
		"raw":         res.Raw,
		"duration_ms": res.DurationMS,
		"truncated":   res.Truncated,
	})
}
