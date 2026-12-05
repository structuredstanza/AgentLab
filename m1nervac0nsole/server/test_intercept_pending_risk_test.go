package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

// Every pending approval carries a deterministic risk estimate computed from the
// tool name and input, so the queue can be triaged before a person reads it.
func TestInterceptPendingListCarriesRiskScore(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}

	id, err := m.pg.CreateInterceptPending(0, 0, "", "worker", "Bash", []byte(`{"command":"rm -rf /"}`), "risk test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })

	rec := httptest.NewRecorder()
	s.interceptListPending(rec, httptest.NewRequest(http.MethodGet, "/api/intercept/pending", nil))
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Pending []struct {
			ID        int64  `json:"id"`
			ToolName  string `json:"tool_name"`
			RiskScore struct {
				Score   int      `json:"score"`
				Level   string   `json:"level"`
				Reasons []string `json:"reasons"`
			} `json:"risk_score"`
		} `json:"pending"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, p := range out.Pending {
		if p.ID != id {
			continue
		}
		if p.RiskScore.Level != "high" || p.RiskScore.Score < 70 {
			t.Fatalf("rm -rf scored %+v, want high", p.RiskScore)
		}
		if len(p.RiskScore.Reasons) == 0 {
			t.Fatal("a high risk score must say why")
		}
		return
	}
	t.Fatalf("pending %d not in response: %s", id, rec.Body.String())
}

// Invalid regex rules are refused at the API, so the fail-closed block in the
// interceptor only ever guards rows that already existed.
func TestInterceptRuleRejectsInvalidRegex(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}

	body := func() []byte {
		raw, _ := json.Marshal(map[string]any{
			"name": "w1b-invalid-regex", "enabled": true, "priority": 1000,
			"match_target": "tool_input", "match_type": "regex", "pattern": "(",
			"action": "deny", "message": "", "timeout_enabled": false,
			"timeout_seconds": 60, "timeout_action": "deny",
		})
		return raw
	}
	rec := httptest.NewRecorder()
	s.interceptCreateRule(rec, httptest.NewRequest(http.MethodPost, "/api/intercept/rules", bytes.NewReader(body())))
	if rec.Code != 400 {
		t.Fatalf("create with an invalid regex got %d, want 400: %s", rec.Code, rec.Body.String())
	}

	const name = "w1b-invalid-regex-update"
	rule, err := m.pg.CreateInterceptRule(name, "tool_input", "string", "marker", "deny", "", 1000, true, false, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID) })
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/intercept/rules/1", bytes.NewReader(body()))
	req.SetPathValue("id", strconv.FormatInt(rule.ID, 10))
	s.interceptUpdateRule(rec, req)
	if rec.Code != 400 {
		t.Fatalf("update with an invalid regex got %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if err := m.pg.DeleteInterceptRule(rule.ID); err != nil {
		t.Fatal(err)
	}
	m.interceptor.Invalidate()
}
