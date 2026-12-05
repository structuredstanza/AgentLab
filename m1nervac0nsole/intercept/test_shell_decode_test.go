package intercept

import (
	"regexp"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

func testRule(action, matchType, pattern string) compiledRule {
	r := compiledRule{InterceptRule: db.InterceptRule{
		MatchTarget: "tool_input",
		MatchType:   matchType,
		Pattern:     pattern,
		Action:      action,
	}}
	if matchType == "regex" {
		r.re = regexp.MustCompile(pattern)
	}
	return r
}

// Bash removes quotes and backslashes before running a command, so a text rule
// written for "rm -rf" must also meet r\m -rf and "r"m -rf: the raw JSON never
// contains the string the rule looks for.
func TestRuleMatchesShellDecodedBashCommand(t *testing.T) {
	deny := testRule("deny", "contains", "rm -rf")
	for _, in := range []string{
		`{"command":"r\\m -rf /"}`,
		`{"command":"\"r\"m -rf /"}`,
		`{"command":"rm -rf /"}`,
		`{"command":"cd /tmp && r\\m -rf /"}`,
		`{"command":"$'\\x72m' -rf /"}`,
	} {
		if !ruleMatches(deny, "Bash", []byte(in)) {
			t.Errorf("decoded deny rule missed %s", in)
		}
	}
	for _, in := range []string{
		`{"command":"ls -la"}`,
		`{"command":"echo hello"}`,
	} {
		if ruleMatches(deny, "Bash", []byte(in)) {
			t.Errorf("benign command matched the deny rule: %s", in)
		}
	}
}

// Decoding widens deny and ask rules only: an allow rule must not start
// permitting a call it never saw as written.
func TestShellDecodingDoesNotWidenAllowRules(t *testing.T) {
	allow := testRule("allow", "contains", "rm -rf")
	if ruleMatches(allow, "Bash", []byte(`{"command":"r\\m -rf /"}`)) {
		t.Fatal("an allow rule matched only because the command was decoded")
	}
	if !ruleMatches(allow, "Bash", []byte(`{"command":"rm -rf /"}`)) {
		t.Fatal("an allow rule stopped matching the text as written")
	}
}

// A Bash command the shell parser rejects is a command nobody decoded: a deny
// or ask rule must apply rather than let it through.
func TestDenyRuleFailsClosedOnUnparsableCommand(t *testing.T) {
	deny := testRule("deny", "contains", "ls")
	in := []byte(`{"command":"echo \"unterminated"}`)
	if !ruleMatches(deny, "Bash", in) {
		t.Fatal("an unparsable Bash command was not blocked by a deny rule")
	}
	ask := testRule("ask", "contains", "ls")
	if !ruleMatches(ask, "Bash", in) {
		t.Fatal("an unparsable Bash command was not asked about by an ask rule")
	}
	allow := testRule("allow", "contains", "ls")
	if ruleMatches(allow, "Bash", in) {
		t.Fatal("an unparsable command was allowed by decoding failure")
	}
	// Another tool's input has no shell command to decode; nothing fails closed.
	if ruleMatches(deny, "Write", []byte(`{"command":"echo \"unterminated"}`)) {
		t.Fatal("a non-Bash call was matched from a shell parse failure")
	}
}
