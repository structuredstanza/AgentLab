package server

import (
	"strings"
	"testing"
)

// The editor's test action runs the same command a worker would; a deny rule
// that stops the worker must stop the test before it dispatches.
func TestTestCustomToolRefusesDeniedCommand(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	const name = "w1b-test-tool-deny"
	clean := func() {
		_, _ = m.pg.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name)
		m.interceptor.Invalidate()
	}
	clean()
	t.Cleanup(clean)
	if _, err := m.pg.CreateInterceptRule(name, "tool_input", "string", "w1b-marker", "deny", "test deny", 10000, true, false, 60, "deny"); err != nil {
		t.Fatal(err)
	}
	m.interceptor.Invalidate()

	s := &Server{m: m}
	code, body := postTestTool(t, s, map[string]any{
		"kind":   "command",
		"exec":   map[string]any{"command": "echo w1b-marker"},
		"params": map[string]any{},
	})
	if code != 200 {
		t.Fatalf("status %d: %s", code, body)
	}
	out, isErr := testToolResult(t, body)
	if !isErr {
		t.Fatalf("a denied command ran in the test endpoint: %q", out)
	}
	if !strings.Contains(out, "platform control") || !strings.Contains(out, "test deny") {
		t.Fatalf("the refusal does not carry the rule's reason: %q", out)
	}
}
