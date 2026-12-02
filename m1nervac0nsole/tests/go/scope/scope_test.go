package scope_test

import (
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/scope"
)

func rule(effect scope.Effect, pattern, note string) scope.Rule {
	return scope.Rule{ID: pattern + "/" + string(effect), Effect: effect, Pattern: pattern, Note: note}
}

// The boundary a typical bug-bounty scope table describes, with the two cases
// that actually bite: a wildcard that must cover the apex, and a parked domain
// that must stay excluded.
var engagement = []scope.Rule{
	rule(scope.Include, "*.target.example", ""),
	rule(scope.Include, "target.example", ""),
	rule(scope.Exclude, "parked.example", "parked by the registrar, not the program"),
	rule(scope.Exclude, "*/admin/*", "program policy 1.1: admin paths out of scope"),
}

func verdict(t *testing.T, value string, rules []scope.Rule) scope.Verdict {
	t.Helper()
	return scope.Evaluate(scope.ParseAsset(value), rules)
}

func TestScopeEvaluate(t *testing.T) {
	cases := []struct {
		name       string
		value      string
		rules      []scope.Rule
		wantStatus scope.Status
		wantNote   string
	}{
		{"no rules is unknown", "target.example", nil, scope.Unknown, ""},
		{"wildcard covers subdomain", "api.target.example", engagement, scope.In, ""},
		{"url userinfo in-scope", "https://user:pass@api.target.example/admin", engagement, scope.In, ""},
		{"url userinfo excluded host", "https://user:pass@parked.example/", engagement, scope.Out, ""},
		{"wildcard covers apex", "target.example", []scope.Rule{rule(scope.Include, "*.target.example", "")}, scope.In, ""},
		{"lookalike domain", "nottarget.example", engagement, scope.Unknown, ""},
		{"lookalike suffix", "target.example.evil.test", engagement, scope.Unknown, ""},
		{
			name:       "exclusion wins over narrower include",
			value:      "app.target.example",
			rules:      []scope.Rule{rule(scope.Include, "app.target.example", ""), rule(scope.Exclude, "*.target.example", "")},
			wantStatus: scope.Out,
		},
		{"exclusion names its note", "parked.example", engagement, scope.Out, "parked by the registrar"},
		{"url inherits host verdict", "https://api.target.example/v1/users", engagement, scope.In, ""},
		{"path glob excludes in-scope host", "https://api.target.example/admin/users", engagement, scope.Out, ""},
		{"path glob allows other paths", "https://api.target.example/api/users", engagement, scope.In, ""},
		{"ip inside cidr", "10.20.5.9", []scope.Rule{rule(scope.Include, "10.20.0.0/16", "")}, scope.In, ""},
		{"ip outside cidr", "10.21.5.9", []scope.Rule{rule(scope.Include, "10.20.0.0/16", "")}, scope.Unknown, ""},
		{"cidr fully contained", "10.20.4.0/24", []scope.Rule{rule(scope.Include, "10.20.0.0/16", "")}, scope.In, ""},
		{"cidr partly overlapping", "10.0.0.0/8", []scope.Rule{rule(scope.Include, "10.20.0.0/16", "")}, scope.Unknown, ""},
		{"hostname rule ignores ip", "10.20.5.9", engagement, scope.Unknown, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := verdict(t, tc.value, tc.rules)
			if v.Status != tc.wantStatus {
				t.Fatalf("status = %q, want %q (%s)", v.Status, tc.wantStatus, v.Reason)
			}
			if tc.wantNote != "" && !strings.Contains(v.Reason, tc.wantNote) {
				t.Fatalf("reason = %q, want %q", v.Reason, tc.wantNote)
			}
		})
	}
}

func TestScopeProblem(t *testing.T) {
	for _, tc := range []struct {
		name     string
		inputs   []string
		wantPass bool
	}{
		{"rejects policy as scope", []string{"class:dos-flooding", "device:remaining-functions", "asset:brand-products"}, false},
		{"accepts real assets", []string{"target.example", "*.target.example", "10.20.0.0/16", "*/admin/*", "https://app.target.example/admin", "localhost"}, true},
		{"rejects wildcard everything", []string{"*", "*.", ""}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, in := range tc.inputs {
				err := scope.Problem(in)
				if tc.wantPass && err != nil {
					t.Errorf("Problem(%q) = %v, want nil", in, err)
				} else if !tc.wantPass && err == nil {
					t.Errorf("Problem(%q) = nil, want a rejection", in)
				}
			}
		})
	}
}

func TestParseAssetDerivesShape(t *testing.T) {
	cases := []struct {
		in    string
		value string
		host  string
		isURL bool
	}{
		{"API.Target.Example", "api.target.example", "api.target.example", false},
		{"https://API.target.example:8443/x?y=1", "https://api.target.example:8443/x?y=1", "api.target.example", true},
		{"https://user:pass@api.target.example/admin", "https://user:pass@api.target.example/admin", "api.target.example", true},
		{"10.20.5.9", "10.20.5.9", "", false},
		{"10.20.0.0/16", "10.20.0.0/16", "", false},
	}
	for _, c := range cases {
		a := scope.ParseAsset(c.in)
		if a.Value != c.value || a.Host != c.host || a.IsURL != c.isURL {
			t.Errorf("ParseAsset(%q) = %+v, want value=%q host=%q isURL=%v", c.in, a, c.value, c.host, c.isURL)
		}
	}
}
