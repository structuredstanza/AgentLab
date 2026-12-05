package db

import (
	"os"
	"testing"
)

func openInterceptPackDB(t *testing.T) *DB {
	t.Helper()
	dsn := os.Getenv("M1NERVAC0NSOLE_PG_DSN")
	if dsn == "" {
		t.Skip("no M1NERVAC0NSOLE_PG_DSN")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func testRulePacks() []InterceptRulePack {
	return []InterceptRulePack{
		{
			Name:        "test-pack-a",
			Description: "first",
			Tools:       []string{"a_tool"},
			Rules: []InterceptRule{{
				Name: "[Pack] a", Priority: 50, MatchTarget: "tool_name", MatchType: "regex",
				Pattern: `^a_tool$`, Action: "allow", Message: "a",
			}},
		},
		{
			Name:        "test-pack-b",
			Description: "second",
			Tools:       []string{"b_tool"},
			Rules: []InterceptRule{{
				Name: "[Pack] b", Priority: 50, MatchTarget: "tool_name", MatchType: "regex",
				Pattern: `^b_tool$`, Action: "allow", Message: "b",
			}},
		},
	}
}

func cleanupTestRulePacks(t *testing.T, d *DB, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE pack=$1`, n); err != nil {
			t.Fatalf("cleanup pack %s: %v", n, err)
		}
	}
}

// Seeded packs start disabled, toggling one pack leaves the others and
// operator rules alone, and re-seeding restores definitions in place.
func TestInterceptRulePackStore(t *testing.T) {
	d := openInterceptPackDB(t)
	packs := testRulePacks()
	cleanupTestRulePacks(t, d, "test-pack-a", "test-pack-b")
	t.Cleanup(func() { cleanupTestRulePacks(t, d, "test-pack-a", "test-pack-b") })

	if err := d.SeedInterceptRulePacks(packs); err != nil {
		t.Fatal(err)
	}
	got, err := d.ListInterceptRulePacks(packs)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "test-pack-a" || got[1].Name != "test-pack-b" {
		t.Fatalf("pack order/shape: %+v", got)
	}
	for _, p := range got {
		if p.Enabled || len(p.Rules) != 1 || p.Rules[0].Pack != p.Name {
			t.Fatalf("pack %s not seeded disabled with its rule: %+v", p.Name, p)
		}
	}

	if n, err := d.SetInterceptRulePackEnabled("test-pack-a", true); err != nil || n != 1 {
		t.Fatalf("enable pack a: n=%d err=%v", n, err)
	}
	got, err = d.ListInterceptRulePacks(packs)
	if err != nil {
		t.Fatal(err)
	}
	if !got[0].Enabled || got[1].Enabled {
		t.Fatalf("toggling pack a changed the wrong pack: a=%v b=%v", got[0].Enabled, got[1].Enabled)
	}

	var id int64
	if err := d.QueryRow(`SELECT id FROM intercept_rules WHERE pack='test-pack-a'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE intercept_rules SET pattern='tampered' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if err := d.SeedInterceptRulePacks(packs); err != nil {
		t.Fatal(err)
	}
	var gotID int64
	var pattern string
	if err := d.QueryRow(`SELECT id, pattern FROM intercept_rules WHERE pack='test-pack-a'`).Scan(&gotID, &pattern); err != nil {
		t.Fatal(err)
	}
	if gotID != id || pattern != `^a_tool$` {
		t.Fatalf("re-seed not in place: id %d->%d pattern=%q", id, gotID, pattern)
	}
}
