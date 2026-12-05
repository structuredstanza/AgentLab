package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/intercept"
)

// The rule pack API lists the code-defined packs with their stored rules and
// toggles exactly one pack's rows.
func TestInterceptRulePackAPI(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v), skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	m := &Manager{pg: d, interceptor: intercept.New(d)}
	s := &Server{m: m}
	t.Cleanup(func() { _, _ = d.Exec(`UPDATE intercept_rules SET enabled=false WHERE pack<>''`) })
	if _, err := d.Exec(`UPDATE intercept_rules SET enabled=false WHERE pack<>''`); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.interceptListRulePacks(rec, httptest.NewRequest(http.MethodGet, "/api/intercept/rule-packs", nil))
	if rec.Code != 200 {
		t.Fatalf("list packs: %d %s", rec.Code, rec.Body.String())
	}
	var list struct {
		Packs []db.InterceptRulePack `json:"packs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Packs) != len(intercept.RulePacks) {
		t.Fatalf("got %d packs, want %d", len(list.Packs), len(intercept.RulePacks))
	}
	for _, p := range list.Packs {
		if p.Enabled || len(p.Rules) == 0 || len(p.Tools) == 0 {
			t.Fatalf("pack %s not disabled/seeded with tools: %+v", p.Name, p)
		}
		for _, r := range p.Rules {
			if r.Pack != p.Name {
				t.Fatalf("pack %s returned rule with pack=%q", p.Name, r.Pack)
			}
		}
	}

	body := strings.NewReader(`{"enabled":true}`)
	req := httptest.NewRequest(http.MethodPut, "/api/intercept/rule-packs/passive-recon", body)
	req.SetPathValue("name", intercept.RulePackPassiveRecon)
	rec = httptest.NewRecorder()
	s.interceptSetRulePack(rec, req)
	if rec.Code != 200 {
		t.Fatalf("enable pack: %d %s", rec.Code, rec.Body.String())
	}

	var enabled, otherEnabled int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE pack=$1 AND enabled`,
		intercept.RulePackPassiveRecon).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE pack=$1 AND enabled`,
		intercept.RulePackReadonlyPlatform).Scan(&otherEnabled); err != nil {
		t.Fatal(err)
	}
	if enabled == 0 || otherEnabled != 0 {
		t.Fatalf("pack toggle leaked: passive=%d readonly=%d", enabled, otherEnabled)
	}

	req = httptest.NewRequest(http.MethodPut, "/api/intercept/rule-packs/nope", strings.NewReader(`{"enabled":true}`))
	req.SetPathValue("name", "nope")
	rec = httptest.NewRecorder()
	s.interceptSetRulePack(rec, req)
	if rec.Code != 404 {
		t.Fatalf("unknown pack: %d %s", rec.Code, rec.Body.String())
	}
}
