package server

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/traffic"
)

// Capture rewrite rule administration. Rules live in the traffic index and are
// applied by the recorder before forwarding; no enabled rule means no rewriting.

func rewriteErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeErr(w, http.StatusNotFound, "rewrite rule not found")
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}

func (s *Server) listTrafficRewriteRules(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	rules, err := tr.RewriteRules()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
}

// createTrafficRewriteRule always stores the rule disabled, whatever the body
// says: a rule is enabled by the toggle or a later update.
func (s *Server) createTrafficRewriteRule(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	var rule traffic.RewriteRule
	if err := decode(r, &rule); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	rule.ID, rule.CreatedAt, rule.UpdatedAt = 0, 0, 0
	rule.Enabled = false
	created, err := tr.CreateRewriteRule(rule)
	if err != nil {
		rewriteErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, created)
}

func (s *Server) updateTrafficRewriteRule(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad rule id")
		return
	}
	var rule traffic.RewriteRule
	if err := decode(r, &rule); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	rule.ID, rule.CreatedAt, rule.UpdatedAt = 0, 0, 0
	updated, err := tr.UpdateRewriteRule(id, rule)
	if err != nil {
		rewriteErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) deleteTrafficRewriteRule(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad rule id")
		return
	}
	if err := tr.DeleteRewriteRule(id); err != nil {
		rewriteErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) toggleTrafficRewriteRule(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, http.StatusServiceUnavailable, "traffic store is not available")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad rule id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if err := tr.SetRewriteRuleEnabled(id, req.Enabled); err != nil {
		rewriteErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": req.Enabled})
}
