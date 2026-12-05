package db

import (
	"strings"
	"testing"
)

// A discovered URL can carry credentials; neither the asset row nor an export
// may keep them.
func TestNormalizeURLStripsUserinfo(t *testing.T) {
	got := normalizeURL("https://alice:s3cret@Example.COM/path?q=1")
	if strings.Contains(got, "s3cret") || strings.Contains(got, "alice@") || strings.Contains(got, "@") {
		t.Fatalf("normalized URL kept userinfo: %q", got)
	}
	if got != "https://example.com/path?q=1" {
		t.Fatalf("normalizeURL = %q", got)
	}
}

func TestParseDSLRefusesOversizedAndDeepQueries(t *testing.T) {
	long := strings.Repeat("task_id=1+", maxDSLBytes)
	if _, err := ParseDSL(long); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized DSL was accepted: %v", err)
	}
	deep := strings.Repeat("(", maxDSLParens/2+1) + "task_id=1" + strings.Repeat(")", maxDSLParens/2+1)
	if _, err := ParseDSL(deep); err == nil || !strings.Contains(err.Error(), "parentheses") {
		t.Fatalf("deeply nested DSL was accepted: %v", err)
	}
	if _, err := ParseDSL("task_id=1"); err != nil {
		t.Fatalf("a plain query was refused: %v", err)
	}
}
