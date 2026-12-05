package limits

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// NoiseProfile is the per-host pacing a gateway request obeys. The zero value
// and the "off" profile add no latency, which is the default: an operator who
// has not asked for quiet traffic is not slowed down.
type NoiseProfile struct {
	// Name is the setting value: off, polite or stealth.
	Name string
	// RPS is the sustained request rate one host may see.
	RPS float64
	// Burst is the token bucket capacity. One means a strict pace with no
	// opening burst, so a page's assets do not arrive in a single volley.
	Burst float64
	// MaxPerHost bounds requests in flight to one host.
	MaxPerHost int
	// Jitter is the longest random delay added to each request, so a client
	// does not settle into a machine-regular rhythm.
	Jitter time.Duration
	// BackoffDefault applies on 429/503 without a usable Retry-After.
	BackoffDefault time.Duration
	// BackoffMax caps the Retry-After a host can impose.
	BackoffMax time.Duration
}

// Enabled reports whether the profile paces anything.
func (p NoiseProfile) Enabled() bool {
	return p.Name != "" && p.Name != "off" && p.RPS > 0
}

var noiseProfiles = map[string]NoiseProfile{
	"off": {Name: "off"},
	"polite": {
		Name:           "polite",
		RPS:            5,
		Burst:          1,
		MaxPerHost:     4,
		Jitter:         100 * time.Millisecond,
		BackoffDefault: 5 * time.Second,
		BackoffMax:     60 * time.Second,
	},
	"stealth": {
		Name:           "stealth",
		RPS:            1,
		Burst:          1,
		MaxPerHost:     1,
		Jitter:         500 * time.Millisecond,
		BackoffDefault: 10 * time.Second,
		BackoffMax:     60 * time.Second,
	},
}

// NoiseProfileByName resolves a setting value. An empty value is off; an
// unknown one is off with ok=false, so a handler can refuse it instead of
// silently pacing or silently ignoring the operator.
func NoiseProfileByName(name string) (NoiseProfile, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		n = "off"
	}
	p, ok := noiseProfiles[n]
	return p, ok
}

// CanonicalHost is the bucket key for one origin host: lowercase, without a
// trailing dot, a port, or an alternate IP spelling. Two spellings of the same
// host must share a bucket, or each would get its own rate and in-flight cap.
func CanonicalHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	if strings.HasPrefix(h, "[") {
		// [::1] or [::1]:443 -> ::1
		if end := strings.Index(h, "]"); end > 0 {
			h = h[1:end]
		}
	}
	// One colon is host:port; more is an IPv6 literal.
	if strings.Count(h, ":") == 1 {
		if i := strings.LastIndex(h, ":"); i > 0 {
			if _, err := strconv.Atoi(h[i+1:]); err == nil {
				h = h[:i]
			}
		}
	}
	h = strings.TrimSuffix(strings.Trim(h, "[]"), ".")
	if a, err := netip.ParseAddr(h); err == nil {
		return a.String()
	}
	return h
}
