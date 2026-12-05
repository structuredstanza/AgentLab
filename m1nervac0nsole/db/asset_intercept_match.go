package db

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// Matching/enforcement layer for asset intercept rules. asset_intercept.go only handles rule storage; this file is responsible for matching the
// Match the domain/IP/URL of the "target asset" against the enabled rules. Provided for agent tools (add_intent, IP/URL
// Called before insert_assets issues an intent / inserts assets; if matched, the operation is rejected.

// CanonicalInterceptDomain canonicalizes one side of a domain comparison: trim,
// lower-case, drop one trailing dot, and map to IDNA ASCII (a name IDNA cannot
// map is compared as written). A rule stored as "Example.COM." must still match
// "example.com", and a Unicode name must meet its punycode spelling.
func CanonicalInterceptDomain(s string) string {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if d == "" {
		return ""
	}
	if ascii, err := idna.Lookup.ToASCII(d); err == nil && ascii != "" {
		return ascii
	}
	return d
}

// CanonicalInterceptIP canonicalizes one side of an IP comparison: IPv4-mapped
// IPv6 addresses are unmapped and any zone is dropped, so "0:0:0:0:0:0:0:1"
// and "::1" compare equal. ok is false when s is not an IP literal.
func CanonicalInterceptIP(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return a.Unmap().WithZone("").String(), true
}

// CanonicalAssetRulePattern returns the form an asset rule pattern is stored in.
// Domain and IP patterns are canonicalized so the rule matches every equivalent
// spelling of the target; URL patterns are kept as written.
func CanonicalAssetRulePattern(kind, pattern string) string {
	p := strings.TrimSpace(pattern)
	switch kind {
	case "exact_domain", "fuzzy_domain":
		return CanonicalInterceptDomain(p)
	case "exact_ip", "fuzzy_ip":
		if c, ok := CanonicalInterceptIP(p); ok {
			return c
		}
	}
	return p
}

// AssetInterceptKindLabel returns the display label for an asset rule kind.
func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "Domain (exact)"
	case "exact_ip":
		return "IP (exact)"
	case "exact_url":
		return "URL (exact)"
	case "fuzzy_domain":
		return "Domain (fuzzy)"
	case "fuzzy_ip":
		return "IP (fuzzy)"
	case "fuzzy_url":
		return "URL (fuzzy)"
	case "cidr":
		return "CIDR range"
	}
	return kind
}

// Reason describes the matched rule and includes its note when present.
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("matched asset intercept rule [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += " (" + note + ")"
	}
	return s
}

// matchOne checks whether a single enabled rule matches the given domain/IP/URL candidate strings, and returns the specific value that matched.
//
// Domains and IPs are canonicalized on BOTH sides: the candidates come from the
// intercept layer with its own spelling, and an operator rule can be stored with
// any equivalent one (upper case, a trailing dot, a fully expanded IPv6
// address). Comparing raw strings let such a block rule silently fail open.
func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		want := CanonicalInterceptDomain(p)
		if want == "" {
			return "", false
		}
		for _, d := range domains {
			if CanonicalInterceptDomain(d) == want {
				return d, true
			}
		}
	case "exact_ip":
		want, ok := CanonicalInterceptIP(p)
		if !ok {
			return "", false
		}
		for _, ip := range ips {
			if got, ok := CanonicalInterceptIP(ip); ok && got == want {
				return ip, true
			}
		}
	case "exact_url":
		for _, u := range urls {
			if strings.TrimSpace(u) == p {
				return u, true
			}
		}
	case "fuzzy_domain":
		lp := CanonicalInterceptDomain(p)
		if lp == "" {
			return "", false
		}
		for _, d := range domains {
			if cd := CanonicalInterceptDomain(d); cd != "" && strings.Contains(cd, lp) {
				return d, true
			}
		}
	case "fuzzy_ip":
		// A substring of the address as written and of its canonical form, so
		// "0:0:0:0:0:0:0:1" and "::0001" meet a "::1" rule. A pattern that is a
		// whole address is canonicalized too; a partial one ("10.0.") is not.
		lp := strings.ToLower(p)
		if c, ok := CanonicalInterceptIP(p); ok {
			lp = c
		}
		for _, ip := range ips {
			raw := strings.ToLower(strings.TrimSpace(ip))
			if raw == "" {
				continue
			}
			if strings.Contains(raw, lp) {
				return ip, true
			}
			if c, ok := CanonicalInterceptIP(raw); ok && strings.Contains(c, lp) {
				return ip, true
			}
		}
	case "fuzzy_url":
		lp := strings.ToLower(p)
		for _, u := range urls {
			if u != "" && strings.Contains(strings.ToLower(u), lp) {
				return u, true
			}
		}
	case "cidr":
		_, ipnet, err := net.ParseCIDR(p)
		if err != nil {
			return "", false
		}
		for _, ip := range ips {
			// Canonical first: net.ParseIP refuses a zone-qualified address.
			if c, ok := CanonicalInterceptIP(ip); ok && ipnet.Contains(net.ParseIP(c)) {
				return ip, true
			}
		}
	}
	return "", false
}

// MatchAssetInterceptRules returns the first enabled rule that matches the given domain/IP/URL candidate strings, along with the specific value that matched.
// Used by insert_assets to match against the raw input (the assetInputItem not yet persisted to the database).
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

// interceptCandidates extracts domain/IP/URL candidate strings from one persisted asset for intercept matching.
// The host of a URL is split out and classified, so that service-type assets carrying only a URL can also be matched by domain/IP rules.
func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	// A service on an IP literal stores the address in `domain` and leaves `ip`
	// empty (see UpsertOtherService), so classify it like the URL host below or
	// exact_ip/fuzzy_ip/cidr rules never see it.
	if d := strings.TrimSpace(a.Domain); d != "" {
		if net.ParseIP(d) != nil {
			add(&ips, d)
		} else {
			add(&domains, d)
		}
	}
	add(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// InterceptLabel returns a short identifier for the asset, used in the agent's instruction message.
func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("Asset #%d[%s] %s", a.ID, a.Type, target)
}

// hasEnabledRule reports whether the rule set contains any enabled rule.
func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision is the result of the "block first, then allow" gate's evaluation of a group of candidate strings.
type AssetGateDecision struct {
	Allowed bool
	Reason  string // Reason for denial (excluding the asset identifier); empty when Allowed=true
}

// EvaluateAssetGate performs the task-level gate decision:
//  1. If any enabled blockRules matches → deny (block reason).
//  2. Otherwise, if allowRules has any enabled entry and none match → deny (not within the allowed scope).
//  3. Otherwise, allow.
//
// When allowRules is empty or has no enabled entries, the allow gate does not take effect (i.e., the allowlist is not enabled and all assets are let through),
// Avoid having "no allow rules configured" block all assets.
func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	if rule, _, ok := MatchAssetInterceptRules(blockRules, domains, ips, urls); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := MatchAssetInterceptRules(allowRules, domains, ips, urls); !ok {
			return AssetGateDecision{Allowed: false, Reason: "Not in the task's allowed (allowlist) scope; testing is not permitted"}
		}
	}
	return AssetGateDecision{Allowed: true}
}

// AssetInterceptHit describes an asset rejected by the gate (either a match on an intercept rule, or not within the allowed scope).
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string // Human-readable reason
}

// Describe returns a human-readable description: asset information + reason.
func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

// ListAssetInterceptRules is a pass-through to the same-named method on *DB, letting callers that only hold an AssetStore
// that only hold an AssetStore (such as the agent tool) can also read the rules.
func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

// CheckAssetsIntercept loads assets by id, runs the "intercept first, then allow" gate check on each one, and returns all
// Rejected assets. Block rules = global ∪ task-level block; allow rules = task-level allow (this task only).
// Return early when there is no id. Use the global GetByIDs (not filtered by task scope) so that block rules are not weakened by scope.
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	var allowRules []AssetInterceptRule
	if taskID > 0 {
		tb, ta, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, err
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	// Neither block rules nor enabled allow rules exist → no decision needed, allow everything.
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		if d := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
