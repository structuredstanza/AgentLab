package server

import (
	"fmt"
	"net/http"
)

// maxBatchDecideIDs bounds one batch decision request.
const maxBatchDecideIDs = 100

// handleInterceptBatchDecide applies one human decision to several pending
// requests. Each id goes through the same Interceptor.Decide as the single
// decide route, with the same waiter wake-up and audit row; one id failing
// (already decided, gone) is reported for that id and does not stop the others.
// The route is registered by the parent (POST /api/intercept/pending/batch-decide).
func (s *Server) handleInterceptBatchDecide(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs      []int64 `json:"ids"`
		Decision string  `json:"decision"` // "allowed" | "denied"
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Decision != "allowed" && req.Decision != "denied" {
		writeErr(w, 400, "the decision must be allowed or denied")
		return
	}
	if len(req.IDs) == 0 || len(req.IDs) > maxBatchDecideIDs {
		writeErr(w, 400, fmt.Sprintf("ids must list between 1 and %d pending ids", maxBatchDecideIDs))
		return
	}
	seen := make(map[int64]bool, len(req.IDs))
	ids := make([]int64, 0, len(req.IDs))
	for _, id := range req.IDs {
		if id <= 0 {
			writeErr(w, 400, fmt.Sprintf("bad pending id %d", id))
			return
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	results := s.m.interceptor.DecideMany(ids, req.Decision == "allowed")
	decided := 0
	for _, res := range results {
		if res.OK {
			decided++
		}
	}
	writeJSON(w, 200, map[string]any{"decided": decided, "failed": len(results) - decided, "results": results})
}
