// Package scope decides whether an asset is inside an engagement's boundary.
//
// The verdict is a decision, not advice. Before this package existed, the
// boundary was prose injected into the agent's prompt, which meant an agent
// that ignored a sentence could touch a host the program never authorized —
// and nothing would notice. Rules are rows, the verdict is computed, and the
// tool guard refuses a call whose target is out of scope.
//
// Three properties are deliberate and each has a test:
//
//   - an exclusion always wins, however specific the include that also matches;
//   - among includes the longest pattern wins, so the reason names the rule an
//     operator would have written;
//   - nothing matching is UNKNOWN, never OUT. A pasted scope table is routinely
//     incomplete, and "nobody said" is not "no".
package scope

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Effect is what a rule does to the assets it matches.
type Effect string

const (
	Include Effect = "include"
	Exclude Effect = "exclude"
)

// Status is the verdict for one asset.
type Status string

const (
	In      Status = "in"
	Out     Status = "out"
	Unknown Status = "unknown"
)

// Rule is one line of the boundary.
type Rule struct {
	ID      string `json:"id"`
	Effect  Effect `json:"effect"`
	Pattern string `json:"pattern"`
	Note    string `json:"note,omitempty"`
}

// Asset is what a rule is judged against.
type Asset struct {
	// Value is the canonical spelling: a lowercased host, a bare IP, a CIDR,
	// or a full URL.
	Value string
	// Host is the hostname an asset lives on: the host itself, or a URL's host.
	// Empty for an IP or CIDR.
	Host string
	// IsURL marks a value that carries a scheme and path.
	IsURL bool
}

// Verdict is the outcome, with the rule that decided it.
type Verdict struct {
	Status Status `json:"status"`
	RuleID string `json:"rule_id,omitempty"`
	Reason string `json:"reason"`
}

var (
	cidrPattern = regexp.MustCompile(`^[0-9a-fA-F.:]+/\d+$`)
	schemePfx   = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)
)

// ParseAsset canonicalises a value into an Asset. The shape of the value
// decides the kind, not a caller's guess: tools and agents mislabel hosts
// constantly, and a rule cannot match a kind that is wrong.
func ParseAsset(value string) Asset {
	v := strings.TrimSpace(value)
	lower := strings.ToLower(v)
	if lower == "" {
		return Asset{}
	}
	if schemePfx.MatchString(lower) {
		host := lower
		if idx := strings.Index(host, "://"); idx >= 0 {
			host = host[idx+3:]
		}
		if idx := strings.IndexAny(host, "/?#"); idx >= 0 {
			host = host[:idx]
		}
		// Userinfo precedes the host; keeping it makes `u:p@host` parse as `u`.
		if at := strings.LastIndex(host, "@"); at >= 0 {
			host = host[at+1:]
		}
		if idx := strings.LastIndex(host, ":"); idx > 0 && !strings.Contains(host[idx:], "]") {
			host = host[:idx]
		}
		return Asset{Value: lower, Host: host, IsURL: true}
	}
	if cidrPattern.MatchString(lower) {
		return Asset{Value: lower}
	}
	if _, err := netip.ParseAddr(lower); err == nil {
		return Asset{Value: lower}
	}
	host := strings.TrimSuffix(lower, ".")
	return Asset{Value: host, Host: host}
}

// Evaluate judges an asset against the boundary.
func Evaluate(asset Asset, rules []Rule) Verdict {
	if len(rules) == 0 {
		return Verdict{Status: Unknown, Reason: "no scope rules defined yet"}
	}

	pa := parseAssetNet(asset)
	var (
		bestOut, bestIn Rule
		hasOut, hasIn   bool
	)
	for _, r := range rules {
		if !matchesParsed(r.Pattern, pa) {
			continue
		}
		if r.Effect == Exclude {
			if !hasOut || len(r.Pattern) > len(bestOut.Pattern) {
				bestOut = r
				hasOut = true
			}
		} else {
			if !hasIn || len(r.Pattern) > len(bestIn.Pattern) {
				bestIn = r
				hasIn = true
			}
		}
	}

	// An exclusion wins however narrow the include beside it: a host someone
	// deliberately ruled out must not be rescued by a more specific rule.
	if hasOut {
		return Verdict{Status: Out, RuleID: bestOut.ID, Reason: "excluded by " + describe(bestOut)}
	}
	if hasIn {
		return Verdict{Status: In, RuleID: bestIn.ID, Reason: "in scope by " + describe(bestIn)}
	}
	return Verdict{Status: Unknown, Reason: "no scope rule matches " + asset.Value}
}

// Matches reports whether a single pattern covers asset without allocating a
// rule slice or verdict string.
func Matches(asset Asset, pattern string) bool {
	return matchesParsed(pattern, parseAssetNet(asset))
}

func describe(r Rule) string {
	if r.Note != "" {
		return r.Pattern + " (" + r.Note + ")"
	}
	return r.Pattern
}

type parsedAsset struct {
	asset  Asset
	ip     netip.Addr
	hasIP  bool
	prefix netip.Prefix
	hasNet bool
}

func parseAssetNet(asset Asset) parsedAsset {
	pa := parsedAsset{asset: asset}
	if asset.IsURL || asset.Host != "" {
		return pa
	}
	if addr, err := netip.ParseAddr(asset.Value); err == nil {
		pa.ip = addr.Unmap()
		pa.hasIP = true
		return pa
	}
	if cidrPattern.MatchString(asset.Value) {
		if pf, err := netip.ParsePrefix(asset.Value); err == nil {
			pa.prefix = unmapPrefix(pf).Masked()
			pa.hasNet = true
		}
	}
	return pa
}

func unmapPrefix(pf netip.Prefix) netip.Prefix {
	if pf.Addr().Is4In6() && pf.Bits() >= 96 {
		return netip.PrefixFrom(pf.Addr().Unmap(), pf.Bits()-96)
	}
	return pf
}

func matchesParsed(rawPattern string, pa parsedAsset) bool {
	pattern := strings.ToLower(strings.TrimSpace(rawPattern))
	if pattern == "" {
		return false
	}

	// A network rule judges an ip inside it, or a cidr wholly inside it.
	if cidrPattern.MatchString(pattern) {
		netBlock, err := netip.ParsePrefix(pattern)
		if err != nil {
			return false
		}
		netBlock = unmapPrefix(netBlock).Masked()
		if pa.hasIP {
			return netBlock.Contains(pa.ip)
		}
		if pa.hasNet {
			// A partly overlapping range is not in scope: the operator's rule
			// authorizes the whole of what they named, not a superset.
			return netBlock.Contains(pa.prefix.Addr()) && netBlock.Bits() <= pa.prefix.Bits()
		}
		return false
	}

	// A pattern with a slash is a url or path glob, matched against a url.
	if strings.Contains(pattern, "/") {
		return pa.asset.IsURL && globMatch(pattern, pa.asset.Value)
	}

	// A hostname rule judges the host an asset lives on, so a url inherits its
	// host's verdict without a second rule.
	if pa.asset.Host == "" {
		return false
	}
	return hostnameMatch(pattern, pa.asset.Host)
}

// hostnameMatch treats `*.example.com` as covering the apex too, which is how a
// program's scope table reads even though DNS disagrees.
func hostnameMatch(pattern, host string) bool {
	if strings.HasPrefix(pattern, "*.") {
		apex := pattern[2:]
		return host == apex || strings.HasSuffix(host, "."+apex)
	}
	return host == pattern
}

// globMatch is the glob a scope table implies: `*` spans path separators, so
// `*/admin/*` excludes the admin tree of every host rather than one segment of
// it. Anchored at both ends. Implemented iteratively without regexp.Compile.
func globMatch(pattern, value string) bool {
	pi, vi := 0, 0
	starP, starV := -1, 0
	for vi < len(value) {
		vr, vw := utf8.DecodeRuneInString(value[vi:])
		if pi < len(pattern) {
			pr, pw := utf8.DecodeRuneInString(pattern[pi:])
			if pr == '*' {
				starP, starV = pi, vi
				pi += pw
				continue
			}
			if (pr == '?' && vr != '\n') || pr == vr {
				pi += pw
				vi += vw
				continue
			}
		}
		if starP >= 0 && vr != '\n' {
			_, sw := utf8.DecodeRuneInString(value[starV:])
			starV += sw
			vi = starV
			pi = starP + 1
			continue
		}
		return false
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

// Problem explains why a pattern could never match an asset, or returns nil.
//
// A scope rule says WHERE you may test, not WHAT counts as a bug. A program's
// out-of-scope section is usually a mix of the two, and an agent reading it
// will cheerfully file "denial of service by flooding the service" as a rule —
// which can never match anything and leaves the engagement looking bounded
// when it is not. Policy belongs in the task notes; only assets belong here.
func Problem(pattern string) error {
	text := strings.TrimSpace(pattern)
	if text == "" {
		return fmt.Errorf("a scope rule needs a pattern")
	}
	if text == "*" || text == "*." {
		return fmt.Errorf("%q would match everything; name a host, a wildcard, a network or a url glob", text)
	}
	if strings.Contains(text, "/") {
		return nil
	}
	host := strings.TrimPrefix(text, "*.")
	if strings.Contains(host, ":") {
		return fmt.Errorf("%q is not an asset: a scope rule says where you may test, "+
			"not what counts as a bug. Policy belongs in the task notes", text)
	}
	if strings.ContainsAny(host, " \t") {
		return fmt.Errorf("%q contains whitespace and cannot be a host", text)
	}
	if cidrPattern.MatchString(text) {
		return nil
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if !strings.Contains(host, ".") && host != "localhost" {
		return fmt.Errorf("%q is not a host, a wildcard, a network or a url glob", text)
	}
	return nil
}
