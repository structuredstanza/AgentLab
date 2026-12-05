package server

import (
	"log"
	"net/http"
	"strings"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// bulkFindingStatusMax bounds one batch: a page of checkboxes, small enough that
// the request cannot hold a connection for minutes.
const bulkFindingStatusMax = 200

// bulkFindingStatus serves POST /api/findings/bulk-status: one triage state for
// many findings. Each row takes the notifying status change (a real transition
// pushes one event) and has its status mirrored into the exploration node, so
// the per-task tab and the global list agree. Rows that no longer exist are
// skipped; the count reports rows actually updated.
func (s *Server) bulkFindingStatus(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs    []int64 `json:"ids"`
		Status string  `json:"status"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := decode(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	status := strings.TrimSpace(body.Status)
	if !db.ValidFindingStatus(status) {
		writeErr(w, http.StatusBadRequest, "invalid finding status")
		return
	}
	if len(body.IDs) == 0 {
		writeErr(w, http.StatusBadRequest, "ids required")
		return
	}
	if len(body.IDs) > bulkFindingStatusMax {
		writeErr(w, http.StatusBadRequest, "at most 200 ids per batch")
		return
	}
	updated := 0
	for _, id := range body.IDs {
		if id <= 0 {
			continue
		}
		found, err := s.m.pg.SetFindingStatusWithNode(r.Context(), id, status)
		if err != nil {
			log.Printf("[findings] bulk status %d failed: %v", id, err)
			writeErr(w, http.StatusInternalServerError, "finding status update failed")
			return
		}
		if found {
			updated++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": updated})
}
