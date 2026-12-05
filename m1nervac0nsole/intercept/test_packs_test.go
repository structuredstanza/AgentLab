package intercept

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

func openPackDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := os.Getenv("M1NERVAC0NSOLE_PG_DSN")
	if dsn == "" {
		t.Skip("no M1NERVAC0NSOLE_PG_DSN")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func disableAllPacks(t *testing.T, d *db.DB) {
	t.Helper()
	if _, err := d.Exec(`UPDATE intercept_rules SET enabled=false WHERE pack<>''`); err != nil {
		t.Fatalf("disable packs: %v", err)
	}
}

func setPack(t *testing.T, d *db.DB, name string, enabled bool) {
	t.Helper()
	if _, err := d.SetInterceptRulePackEnabled(name, enabled); err != nil {
		t.Fatalf("set pack %s: %v", name, err)
	}
}

func runToolInput(t *testing.T, tool string) []byte {
	t.Helper()
	in, err := json.Marshal(map[string]string{"tool": tool, "target": "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	return in
}

// Packs ship disabled: no pack row is enabled on a fresh or re-seeded database.
func TestRulePacksSeedDisabled(t *testing.T) {
	d := openPackDB(t)
	disableAllPacks(t, d)
	t.Cleanup(func() { disableAllPacks(t, d) })
	if err := d.SeedInterceptRulePacks(RulePacks); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE pack<>'' AND enabled`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d pack rules are enabled, want none", n)
	}
	for _, p := range []string{RulePackReadonlyPlatform, RulePackPassiveRecon} {
		packs, err := d.ListInterceptRulePacks(RulePacks)
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range packs {
			if got.Name == p && (got.Enabled || len(got.Rules) == 0) {
				t.Fatalf("pack %s: enabled=%v rules=%d", p, got.Enabled, len(got.Rules))
			}
		}
	}
}

// passive-recon allows run_tool for the exact passive manifest ids only.
func TestPassiveReconPackAllowsOnlyPassiveManifestIDs(t *testing.T) {
	d := openPackDB(t)
	disableAllPacks(t, d)
	t.Cleanup(func() { disableAllPacks(t, d) })
	ic := New(d)
	setPack(t, d, RulePackPassiveRecon, true)
	ic.Invalidate()

	for _, id := range passiveReconTools {
		dec, ok := ic.Match("run_tool", runToolInput(t, id))
		if !ok || dec.Action != "allow" || dec.RuleName != "[Pack] Passive recon manifests" {
			t.Errorf("run_tool %s: ok=%v dec=%+v, want pack allow", id, ok, dec)
		}
	}
	for _, id := range []string{"nuclei", "sqlmap", "ffuf", "nmap", "masscan"} {
		dec, ok := ic.Match("run_tool", runToolInput(t, id))
		if ok && dec.Action == "allow" {
			t.Errorf("run_tool %s was allowed by the passive pack: %+v", id, dec)
		}
	}
	// A parameter string that decodes to a passive id must not widen the allow.
	sneaky, err := json.Marshal(map[string]any{
		"tool": "nuclei", "target": "example.com",
		"params": map[string]string{"note": `"tool":"dig"`},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec, ok := ic.Match("run_tool", sneaky); ok && dec.Action == "allow" {
		t.Errorf("a decoded parameter value allowed run_tool nuclei: %+v", dec)
	}
	if dec, ok := ic.Match("Bash", []byte(`{"command":"dig example.com"}`)); ok && dec.Action == "allow" {
		t.Errorf("Bash was allowed by the passive pack: %+v", dec)
	}
}

// A built-in deny still wins with every pack enabled.
func TestRulePacksDoNotOutrankBuiltinDeny(t *testing.T) {
	d := openPackDB(t)
	disableAllPacks(t, d)
	t.Cleanup(func() { disableAllPacks(t, d) })
	const builtinName = "[Built-in] Recursive forced delete rm -rf"
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1 AND action='deny' AND enabled`,
		builtinName).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		// Another package's destructive test may have cleared the seeded rules on
		// this shared database; stand in the same priority-100 built-in deny.
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message)
VALUES ($1, true, 100, 'tool_input', 'regex', $2, 'deny', 'Recursive forced deletion is forbidden')`,
			builtinName, `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive)`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, builtinName) })
	}
	ic := New(d)
	for _, p := range RulePacks {
		setPack(t, d, p.Name, true)
	}
	ic.Invalidate()

	dec, ok := ic.Match("Bash", []byte(`{"command":"rm -rf /"}`))
	if !ok || dec.Action != "deny" || dec.RuleName != builtinName {
		t.Fatalf("rm -rf was not denied by the built-in rule with every pack on: ok=%v dec=%+v", ok, dec)
	}
}

// A lower-priority operator ask rule outranks a pack allow.
func TestRulePackAllowYieldsToOperatorAsk(t *testing.T) {
	d := openPackDB(t)
	disableAllPacks(t, d)
	rule, err := d.CreateInterceptRule("[Test] ask run_tool", "tool_name", "regex", `^run_tool$`, "ask", "review this run", 1, true, false, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(rule.ID); disableAllPacks(t, d) })
	ic := New(d)
	setPack(t, d, RulePackPassiveRecon, true)
	ic.Invalidate()

	dec, ok := ic.Match("run_tool", runToolInput(t, "dig"))
	if !ok || dec.Action != "ask" {
		t.Fatalf("operator ask did not outrank the pack allow: ok=%v dec=%+v", ok, dec)
	}
}

// Disabling one pack removes only its own effect; the other pack and operator
// rules keep working.
func TestDisablingRulePackRemovesOnlyItsEffect(t *testing.T) {
	d := openPackDB(t)
	disableAllPacks(t, d)
	operator, err := d.CreateInterceptRule("[Test] deny seabass", "tool_input", "string", "seabass", "deny", "no", 5, true, false, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(operator.ID); disableAllPacks(t, d) })
	ic := New(d)
	setPack(t, d, RulePackPassiveRecon, true)
	setPack(t, d, RulePackReadonlyPlatform, true)
	ic.Invalidate()

	if dec, ok := ic.Match("run_tool", runToolInput(t, "dig")); !ok || dec.Action != "allow" {
		t.Fatalf("dig not allowed before disable: ok=%v dec=%+v", ok, dec)
	}
	setPack(t, d, RulePackPassiveRecon, false)
	ic.Invalidate()

	if dec, ok := ic.Match("run_tool", runToolInput(t, "dig")); ok && dec.Action == "allow" {
		t.Fatalf("dig still allowed after disabling passive-recon: %+v", dec)
	}
	if dec, ok := ic.Match("list_tools", []byte(`{}`)); !ok || dec.Action != "allow" {
		t.Fatalf("readonly-platform effect was lost: ok=%v dec=%+v", ok, dec)
	}
	if dec, ok := ic.Match("Bash", []byte(`{"command":"seabass"}`)); !ok || dec.Action != "deny" {
		t.Fatalf("operator rule was lost: ok=%v dec=%+v", ok, dec)
	}
}

// Re-seeding updates pack rows in place and never touches operator rows or the
// pack's enabled state.
func TestReseedRulePacksUpdatesInPlace(t *testing.T) {
	d := openPackDB(t)
	disableAllPacks(t, d)
	operator, err := d.CreateInterceptRule("[Test] operator survivor", "tool_input", "string", "survivor", "deny", "no", 5, true, false, 60, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteInterceptRule(operator.ID); disableAllPacks(t, d) })
	if err := d.SeedInterceptRulePacks(RulePacks); err != nil {
		t.Fatal(err)
	}
	setPack(t, d, RulePackPassiveRecon, true)

	var id int64
	if err := d.QueryRow(`SELECT id FROM intercept_rules WHERE pack=$1 AND name=$2`,
		RulePackPassiveRecon, "[Pack] Passive recon manifests").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern='tampered', priority=1 WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedInterceptRulePacks(RulePacks); err != nil {
		t.Fatal(err)
	}
	var gotID int64
	var pattern string
	var priority int
	var enabled bool
	if err := d.QueryRow(`SELECT id, pattern, priority, enabled FROM intercept_rules WHERE pack=$1 AND name=$2`,
		RulePackPassiveRecon, "[Pack] Passive recon manifests").Scan(&gotID, &pattern, &priority, &enabled); err != nil {
		t.Fatal(err)
	}
	if gotID != id {
		t.Fatalf("re-seed replaced the row: id %d -> %d", id, gotID)
	}
	if pattern != RulePacks[1].Rules[0].Pattern || priority != 50 {
		t.Fatalf("re-seed did not restore the definition: pattern=%q priority=%d", pattern, priority)
	}
	if !enabled {
		t.Fatal("re-seed disabled an enabled pack")
	}
	var name, opPattern string
	var opEnabled bool
	if err := d.QueryRow(`SELECT name, pattern, enabled FROM intercept_rules WHERE id=$1`, operator.ID).Scan(&name, &opPattern, &opEnabled); err != nil {
		t.Fatal(err)
	}
	if name != "[Test] operator survivor" || opPattern != "survivor" || !opEnabled {
		t.Fatalf("re-seed touched the operator rule: name=%q pattern=%q enabled=%v", name, opPattern, opEnabled)
	}
}

// Approval-required tools still ask with every pack enabled.
func TestRulePacksKeepApprovalRequiredAsk(t *testing.T) {
	d := openPackDB(t)
	disableAllPacks(t, d)
	t.Cleanup(func() { disableAllPacks(t, d) })
	ic := New(d)
	for _, p := range RulePacks {
		setPack(t, d, p.Name, true)
	}
	ic.Invalidate()

	dec, ok := ic.Match("memory_propose", []byte(`{}`))
	if !ok || dec.Action != "ask" {
		t.Fatalf("approval-required tool did not ask with packs on: ok=%v dec=%+v", ok, dec)
	}
}
