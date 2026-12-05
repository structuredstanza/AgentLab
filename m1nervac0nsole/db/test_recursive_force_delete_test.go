package db

import (
	"regexp"
	"testing"
)

// Separated short flags are as destructive as a combined one: `rm -r -f /`
// removed everything while no built-in rule matched.
func TestRecursiveForceDeletePattern(t *testing.T) {
	re := regexp.MustCompile(recursiveForceDeletePattern)
	for _, s := range []string{
		`{"command":"rm -rf /"}`,
		`{"command":"rm -r -f x"}`,
		`{"command":"rm -R -f x"}`,
		`{"command":"rm -f -r /"}`,
		`{"command":"rm -fr /tmp/x"}`,
		`{"command":"rm --recursive dir"}`,
		`{"command":"rm --no-preserve-root -rf /"}`,
		`{"command":"cd /tmp && rm -r -f ."}`,
	} {
		if !re.MatchString(s) {
			t.Errorf("recursive force delete allowed: %s", s)
		}
	}
	for _, s := range []string{
		`{"command":"rm file.txt"}`,
		`{"command":"rm -f file.txt"}`,
		`{"command":"nmap -r -f x"}`,
		`{"command":"rmdir x"}`,
	} {
		if re.MatchString(s) {
			t.Errorf("false positive block: %s", s)
		}
	}
}

// The v7 migration rewrites only a row that still holds the old seed text; an
// operator-edited pattern is never overwritten.
func TestRecursiveForceDeleteMigrationLeavesEditedRows(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	const name = "[Built-in] Recursive forced delete rm -rf"
	// Another package's suite may have cleared intercept_rules on this shared
	// test database; set up the row this migration is about, and restore what
	// was there.
	var before string
	hadRow := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&before) == nil
	restore := func() {
		if hadRow {
			_, _ = d.Exec(`UPDATE intercept_rules SET pattern=$2 WHERE name=$1`, name, before)
		} else {
			_, _ = d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, name)
		}
		_ = d.SetSetting("intercept_recursive_force_delete_v7", "done")
	}
	if !hadRow {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, 100, 'tool_input', 'regex', $2, 'deny', '', false, 60, 'deny')`, name, oldRecursiveForceDeletePattern); err != nil {
			t.Fatal(err)
		}
	}
	restore()
	t.Cleanup(restore)

	run := func() {
		t.Helper()
		if err := d.SetSetting("intercept_recursive_force_delete_v7", ""); err != nil {
			t.Fatal(err)
		}
		if err := d.migrateRecursiveForceDeleteV7(); err != nil {
			t.Fatal(err)
		}
	}
	patternOf := func() string {
		t.Helper()
		var p string
		if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE name=$1`, name).Scan(&p); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// An old seed row is corrected.
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$2 WHERE name=$1`, name, oldRecursiveForceDeletePattern); err != nil {
		t.Fatal(err)
	}
	run()
	if got := patternOf(); got != recursiveForceDeletePattern {
		t.Fatalf("the old seed pattern was not rewritten: %.60q", got)
	}

	// A row the operator edited is left alone.
	const edited = `(?i)\brm\b operator-edited`
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$2 WHERE name=$1`, name, edited); err != nil {
		t.Fatal(err)
	}
	run()
	if got := patternOf(); got != edited {
		t.Fatalf("an operator-edited pattern was overwritten: %q", got)
	}
}
