package intercept

import (
	"os"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// A deny or ask rule whose regex does not compile must block, not be skipped:
// skipping disarmed the rule silently. An allow rule with a bad pattern allows
// nothing, as before.
func TestInvalidRegexRuleBlocks(t *testing.T) {
	dsn := os.Getenv("M1NERVAC0NSOLE_PG_DSN")
	if dsn == "" {
		t.Skip("no M1NERVAC0NSOLE_PG_DSN")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	const badDeny = "w1b-bad-regex-deny"
	const badAllow = "w1b-bad-regex-allow"
	clean := func() {
		_, _ = d.Exec(`DELETE FROM intercept_rules WHERE name IN ($1,$2)`, badDeny, badAllow)
	}
	clean()
	t.Cleanup(clean)

	if _, err := d.CreateInterceptRule(badDeny, "tool_input", "regex", "(", "deny", "", 10000, true, false, 60, "deny"); err != nil {
		t.Fatal(err)
	}
	ic := New(d)
	ic.Invalidate()
	dec, ok := ic.Match("Bash", []byte(`{"command":"ls"}`))
	if !ok || dec.Action != "deny" {
		t.Fatalf("an invalid deny regex did not block: ok=%v dec=%+v", ok, dec)
	}
	if !strings.Contains(dec.Message, "does not compile") {
		t.Fatalf("the block reason does not explain the bad pattern: %q", dec.Message)
	}

	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, badDeny); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CreateInterceptRule(badAllow, "tool_input", "regex", "(", "allow", "", 10000, true, false, 60, "deny"); err != nil {
		t.Fatal(err)
	}
	ic.Invalidate()
	if dec, ok := ic.Match("Bash", []byte(`{"command":"ls"}`)); ok {
		t.Fatalf("an invalid allow regex produced a decision: %+v", dec)
	}
}
