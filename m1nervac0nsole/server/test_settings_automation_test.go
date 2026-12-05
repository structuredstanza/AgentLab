package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Automation toggles are exposed with the defaults their readers assume, and a
// PUT carrying one invalid value writes none of the others.
func TestAutomationSettingsRoundTripAndRejectAtomically(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { m.Close() })
	t.Cleanup(func() {
		for _, s := range automationSettings {
			_ = m.pg.SetSetting(s.key, s.def)
		}
	})
	s := &Server{m: m, jwtKey: []byte("automation-settings-key")}
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, body string) (int, map[string]any) {
		req := httptest.NewRequest(method, "/api/settings", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	// tool_rag_top_k is validated after plan_auto_apply, so a non-atomic write
	// would already have stored plan_auto_apply when the bad value is seen.
	if code, _ := do(http.MethodPut, `{"plan_auto_apply":true,"tool_rag_top_k":0}`); code != http.StatusBadRequest {
		t.Fatalf("invalid PUT = %d, want 400", code)
	}
	if _, got := do(http.MethodGet, ""); got["plan_auto_apply"] != false || got["tool_rag_top_k"] != float64(12) {
		t.Fatalf("a rejected PUT changed settings: plan_auto_apply=%v tool_rag_top_k=%v", got["plan_auto_apply"], got["tool_rag_top_k"])
	}

	code, got := do(http.MethodPut, `{"plan_auto_apply":true,"intent_dedup_mode":"OFF","churn_intercept_threshold":4}`)
	if code != http.StatusOK {
		t.Fatalf("valid PUT = %d", code)
	}
	if got["plan_auto_apply"] != true || got["intent_dedup_mode"] != "off" || got["churn_intercept_threshold"] != float64(4) {
		t.Fatalf("PUT not reflected: %v %v %v", got["plan_auto_apply"], got["intent_dedup_mode"], got["churn_intercept_threshold"])
	}
	if code, _ := do(http.MethodPut, `{"intent_dedup_mode":"hard"}`); code != http.StatusBadRequest {
		t.Fatalf("unknown enum value = %d, want 400", code)
	}
}
