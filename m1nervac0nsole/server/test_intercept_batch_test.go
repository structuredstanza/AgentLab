package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// The batch decide route applies one decision to every id and reports each
// outcome, so a busy approval queue can be cleared in one action.
func TestHandleInterceptBatchDecide(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}

	input := []byte(`{"command":"id"}`)
	a, err := m.pg.CreateInterceptPending(0, 0, "", "", "Bash", input, "batch")
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.pg.CreateInterceptPending(0, 0, "", "", "Bash", input, "batch")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE id IN ($1,$2)`, a, b)
	})

	call := func(body map[string]any) (int, map[string]any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		s.handleInterceptBatchDecide(rec, httptest.NewRequest(http.MethodPost, "/api/intercept/pending/batch-decide", bytes.NewReader(raw)))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, out := call(map[string]any{"ids": []int64{a, b, b}, "decision": "allowed"})
	if code != 200 {
		t.Fatalf("status %d: %v", code, out)
	}
	if out["decided"] != float64(2) || out["failed"] != float64(0) {
		t.Fatalf("batch result = %v, want 2 decided, 0 failed (duplicates counted once)", out)
	}
	for _, id := range []int64{a, b} {
		p, err := m.pg.GetInterceptPending(id)
		if err != nil || p == nil || p.Status != "allowed" {
			t.Fatalf("pending %d: %+v (err %v), want allowed", id, p, err)
		}
	}

	for _, bad := range []map[string]any{
		{"ids": []int64{a}, "decision": "maybe"},
		{"ids": []int64{}, "decision": "allowed"},
		{"ids": []int64{0}, "decision": "allowed"},
	} {
		if code, _ := call(bad); code != 400 {
			t.Errorf("batch body %v got status %d, want 400", bad, code)
		}
	}
}
