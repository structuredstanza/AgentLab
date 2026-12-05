package agent

import (
	"strings"
	"testing"
)

// TestNoiseProfileBlockDefaultsEmpty pins that prompts are unchanged unless the
// operator sets a profile.
func TestNoiseProfileBlockDefaultsEmpty(t *testing.T) {
	for _, v := range []string{"", "off", "OFF", "aggressive"} {
		if got := NoiseProfileBlock(v); got != "" {
			t.Errorf("NoiseProfileBlock(%q) = %q, want empty", v, got)
		}
	}
}

// TestNoiseProfileBlockRendersRates pins the numbers a worker is told to obey,
// so the block cannot drift from the profile the gateway enforces.
func TestNoiseProfileBlockRendersRates(t *testing.T) {
	for _, name := range []string{"polite", "stealth"} {
		got := NoiseProfileBlock(name)
		if !strings.Contains(got, "[Noise profile: "+name+".") {
			t.Errorf("%s block does not name the profile: %q", name, got)
		}
		for i := range got {
			if got[i] >= 0x80 {
				t.Fatalf("%s block is not ASCII", name)
			}
		}
	}
	polite := NoiseProfileBlock("polite")
	for _, want := range []string{"at or below 5 requests per second", "at most 4 in flight", "200 ms", "nmap: -T3", "--delay=0.2"} {
		if !strings.Contains(polite, want) {
			t.Errorf("polite block misses %q", want)
		}
	}
	stealth := NoiseProfileBlock("stealth")
	for _, want := range []string{"at or below 1 request per second", "at most 1 in flight", "1000 ms", "nmap: -T2", "--delay=1"} {
		if !strings.Contains(stealth, want) {
			t.Errorf("stealth block misses %q", want)
		}
	}
}
