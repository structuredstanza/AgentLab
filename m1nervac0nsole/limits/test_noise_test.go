package limits

import "testing"

// TestCanonicalHostCollapsesSpellings pins that every form a scanner or a URL
// can produce for one host maps to one bucket key.
func TestCanonicalHostCollapsesSpellings(t *testing.T) {
	cases := []struct{ in, want string }{
		{"example.com", "example.com"},
		{"EXAMPLE.com.", "example.com"},
		{"https://Example.COM/path?q=1", "example.com"},
		{"example.com:8443", "example.com"},
		{"user@example.com", "example.com"},
		{"127.0.0.1", "127.0.0.1"},
		{"127.0.0.1:8080", "127.0.0.1"},
		{"[::1]", "::1"},
		{"[::1]:443", "::1"},
		{"0:0:0:0:0:0:0:1", "::1"},
		{"2001:db8::1", "2001:db8::1"},
	}
	for _, tc := range cases {
		if got := CanonicalHost(tc.in); got != tc.want {
			t.Errorf("CanonicalHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestNoiseProfileDefaultIsOff pins that the default setting adds no pacing and
// that the two named profiles carry sensible rates.
func TestNoiseProfileDefaultIsOff(t *testing.T) {
	for _, v := range []string{"", "off", "OFF"} {
		p, ok := NoiseProfileByName(v)
		if !ok || p.Enabled() {
			t.Fatalf("NoiseProfileByName(%q) = %+v,%v; want disabled", v, p, ok)
		}
	}
	for _, name := range []string{"polite", "stealth"} {
		p, ok := NoiseProfileByName(name)
		if !ok || !p.Enabled() || p.RPS <= 0 || p.MaxPerHost <= 0 || p.BackoffMax <= 0 {
			t.Fatalf("NoiseProfileByName(%q) = %+v,%v; want an enabled profile", name, p, ok)
		}
	}
	if _, ok := NoiseProfileByName("aggressive"); ok {
		t.Fatal("an unknown profile was accepted")
	}
}
