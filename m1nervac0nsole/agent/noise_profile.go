package agent

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/limits"
)

// noiseProfileHeader starts the code-owned noise block. The block is empty when
// the profile is off, so default prompts are byte-for-byte unchanged.
const noiseProfileHeader = "[Noise profile: "

// NoiseProfileBlock renders the low-and-slow guidance for a noise_profile
// setting value (off, polite or stealth). It is pure and returns "" for off or
// an unknown value, so the caller can append it unconditionally.
func NoiseProfileBlock(profile string) string {
	p, ok := limits.NoiseProfileByName(profile)
	if !ok || !p.Enabled() {
		return ""
	}
	rps := max(int(p.RPS+0.5), 1)
	conc := max(p.MaxPerHost, 1)
	delaySec := strconv.FormatFloat(1/p.RPS, 'f', -1, 64)
	delayMS := int(float64(1000) / p.RPS)
	unit := "requests"
	if rps == 1 {
		unit = "request"
	}
	timing := "-T3"
	if p.Name == "stealth" {
		timing = "-T2"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s%s. Operator setting, not a target fact.]\n", noiseProfileHeader, p.Name)
	fmt.Fprintf(&b, "Keep traffic to each host at or below %d %s per second, at most %d in flight, with at least %d ms between requests, using each tool's own rate or delay flag.\n", rps, unit, conc, delayMS)
	fmt.Fprintf(&b, "nmap: %s --max-rate %d --max-retries 2; nuclei: -rl %d -c %d; httpx: -rl %d -t %d; katana: -rl %d -c %d; ffuf: -rate %d -t %d; sqlmap: --delay=%s --threads=1.\n", timing, rps, rps, conc, rps, conc, rps, conc, rps, conc, delaySec)
	b.WriteString("Prefer passive and read-only checks, one scanner per host at a time. On 429 or 503 stop and back off; never raise the rate to meet a deadline. The gateway paces proxied HTTP requests to this profile; raw scanners are not paced, so these flags remain the brake.\n")
	return b.String()
}
