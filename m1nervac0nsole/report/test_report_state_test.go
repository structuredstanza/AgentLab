package report

import (
	"strings"
	"testing"
	"time"
)

// TestProofStrength pins the three grades: verification plus bound evidence is
// strong, either alone is partial, neither is weak.
func TestProofStrength(t *testing.T) {
	cases := []struct {
		name string
		f    FindingRecord
		want string
	}{
		{"verified with traffic", FindingRecord{VerificationStatus: "verified", EvidenceVersion: 2}, "strong"},
		{"verified only", FindingRecord{VerificationStatus: "verified"}, "partial"},
		{"traffic only", FindingRecord{EvidenceVersion: 1}, "partial"},
		{"verified with a demonstrated PoE", FindingRecord{VerificationStatus: "verified", PoeLevel: 2}, "strong"},
		{"graded only", FindingRecord{PoeLevel: 1}, "partial"},
		{"bare", FindingRecord{}, "weak"},
	}
	for _, tc := range cases {
		if got := ProofStrength(tc.f); got != tc.want {
			t.Fatalf("%s: ProofStrength=%q want %q", tc.name, got, tc.want)
		}
	}
}

// TestTaskMarkdownRendersVerificationAndStaleness: the task report states proof
// strength, verification, counter-evidence, report state, coverage rows, and the
// stale warning; a nil Uncovered list stays "could not be determined".
func TestTaskMarkdownRendersVerificationAndStaleness(t *testing.T) {
	dup := int64(77)
	md := TaskMarkdown(TaskInput{
		Title: "engagement", Goal: "prove ssrf", GeneratedAt: time.Unix(0, 0),
		AssetCounts: map[string]int{"subdomain": 2},
		Findings: []FindingRecord{{
			ID: 1, VulnClass: "ssrf", Name: "Webhook SSRF", Severity: "high",
			Summary: "the webhook fetches internal URLs", EvidenceVersion: 3,
			ReportEvidenceVersion: 1, VerificationStatus: "verified",
			VerificationNote:    "quote matched the bound response",
			ConfidenceRationale: "three independent requests",
			Counterevidence:     "egress deny-list blocks link-local",
			ReportState:         "stale", DuplicateOf: &dup,
		}},
		Coverage: []CoverageRecord{{Target: "app.example.com", Technique: "sql injection", Outcome: "tested", Note: "no injection"}},
	})
	for _, want := range []string{
		"Proof strength**: strong",
		"Verification**: verified - quote matched",
		"Confidence**: three independent requests",
		"Counter-evidence**: egress deny-list",
		"Report state**: stale",
		"evidence changed after its report was written",
		"Duplicate of**: finding 77",
		"| app.example.com | sql injection | tested | no injection |",
		"Coverage could not be determined",
		"final 0, draft 0, stale 1",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report missing %q:\n%s", want, md)
		}
	}
}

// TestTaskMarkdownEmptyCoverageIsUnknown: no coverage rows is stated as unknown,
// never as a clean scope.
func TestTaskMarkdownEmptyCoverageIsUnknown(t *testing.T) {
	md := TaskMarkdown(TaskInput{Title: "t", Uncovered: []UncoveredAsset{}})
	if !strings.Contains(md, "No coverage entries were recorded") {
		t.Fatalf("empty coverage must read as unknown:\n%s", md)
	}
	if !strings.Contains(md, "Every in-scope asset had recorded exploration activity") {
		t.Fatalf("an empty non-nil uncovered list must read as covered:\n%s", md)
	}
}
