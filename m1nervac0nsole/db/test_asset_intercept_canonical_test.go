package db

import "testing"

// A block rule stored with one spelling of an address must match every
// equivalent spelling of the target; comparing raw strings failed open.
func TestAssetInterceptCanonicalIP(t *testing.T) {
	cases := []struct {
		name    string
		pattern string
		ip      string
		want    bool
	}{
		{"compressed rule meets expanded candidate", "::1", "0:0:0:0:0:0:0:1", true},
		{"mapped rule meets IPv4 candidate", "::ffff:127.0.0.1", "127.0.0.1", true},
		{"IPv4 rule meets mapped candidate", "127.0.0.1", "::ffff:127.0.0.1", true},
		{"different addresses do not match", "::1", "0:0:0:0:0:0:0:2", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, got := matchOne(rule("exact_ip", c.pattern, true), nil, []string{c.ip}, nil)
			if got != c.want {
				t.Fatalf("exact_ip %q vs %q = %v, want %v", c.pattern, c.ip, got, c.want)
			}
		})
	}
}

func TestAssetInterceptCanonicalDomain(t *testing.T) {
	if _, ok := matchOne(rule("exact_domain", "Example.COM.", true), []string{"example.com"}, nil, nil); !ok {
		t.Fatal("a rule with a trailing dot and upper case stopped matching")
	}
	if CanonicalInterceptDomain("Example.COM.") != "example.com" {
		t.Fatalf("CanonicalInterceptDomain = %q", CanonicalInterceptDomain("Example.COM."))
	}
}

func TestCanonicalInterceptIP(t *testing.T) {
	for in, want := range map[string]string{
		"::1":             "::1",
		"0:0:0:0:0:0:0:1": "::1",
		"::ffff:10.0.0.1": "10.0.0.1",
		"fe80::1%eth0":    "fe80::1",
	} {
		got, ok := CanonicalInterceptIP(in)
		if !ok || got != want {
			t.Errorf("CanonicalInterceptIP(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	if _, ok := CanonicalInterceptIP("10.0."); ok {
		t.Fatal("a partial address was accepted as an IP literal")
	}
}

func TestCanonicalAssetRulePattern(t *testing.T) {
	for _, c := range []struct{ kind, in, want string }{
		{"exact_ip", "::FFFF:127.0.0.1", "127.0.0.1"},
		{"fuzzy_ip", "10.0.", "10.0."},
		{"exact_domain", " Example.COM. ", "example.com"},
		{"exact_url", " https://x/y ", "https://x/y"},
	} {
		if got := CanonicalAssetRulePattern(c.kind, c.in); got != c.want {
			t.Errorf("CanonicalAssetRulePattern(%q, %q) = %q, want %q", c.kind, c.in, got, c.want)
		}
	}
}

// A rule saved through the store keeps the canonical spelling, so an operator
// typing ::0:1 gets a rule that matches ::1.
func TestAssetRuleStoredCanonical(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	r, err := d.CreateAssetInterceptRule("exact_ip", "::0:1", "canonical test", true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteAssetInterceptRule(r.ID) })
	if r.Pattern != "::1" {
		t.Fatalf("created pattern = %q, want ::1", r.Pattern)
	}
	u, err := d.UpdateAssetInterceptRule(r.ID, "exact_ip", "::FFFF:10.0.0.1", "", true)
	if err != nil {
		t.Fatal(err)
	}
	if u.Pattern != "10.0.0.1" {
		t.Fatalf("updated pattern = %q, want 10.0.0.1", u.Pattern)
	}
}
