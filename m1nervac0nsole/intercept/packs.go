package intercept

import "github.com/structuredstanza/AgentLab/m1nervac0nsole/db"

// Rule pack names. A pack is a code-defined set of allow rules stored as
// ordinary intercept_rules rows tagged with pack=<name>. The pack switch
// toggles only those rows; operator rules (pack='') are never touched.
const (
	RulePackReadonlyPlatform = "readonly-platform"
	RulePackPassiveRecon     = "passive-recon"
)

// readonlyPlatformTools are the read-only platform tools the readonly-platform
// pack allows. The rule pattern below is built from this list, so the card and
// the matcher cannot drift apart.
var readonlyPlatformTools = []string{
	"graph_overview", "list_assets", "list_companies", "list_findings",
	"list_facts", "list_goals", "list_scope", "list_tools", "list_untested_assets",
	"node_detail", "expand_digest", "get_asset", "get_remediation_report",
	"get_worker_output", "get_worker_trace", "search_all_worker_traces",
	"recall", "knowledge_lookup", "describe_tool",
	"traffic_search", "traffic_get", "traffic_blob", "traffic_messages",
}

// passiveReconTools are the manifest ids passive-recon allows through run_tool.
// Exploit tools (nuclei/sqlmap/ffuf and the rest) are deliberately absent, and
// the match is on the exact JSON tool id, so run_tool is never allowed wholesale.
var passiveReconTools = []string{"dig", "whois", "dnsx", "subfinder", "httpx"}

// RulePacks are the code-defined packs. Seeded disabled; an operator enables
// one through the pack API, which toggles exactly its rows. Priority 50 sits
// below every built-in deny (80-100), and Match never lets a pack allow outrank
// a deny or ask rule, so enabling a pack can only relax model review.
var RulePacks = []db.InterceptRulePack{
	{
		Name:        RulePackReadonlyPlatform,
		Description: "Allow read-only platform tools: graph, list, describe, recall, knowledge lookup and traffic reads.",
		Tools:       readonlyPlatformTools,
		Rules: []db.InterceptRule{
			{
				Name:        "[Pack] Read-only platform tools",
				Priority:    50,
				MatchTarget: "tool_name",
				MatchType:   "regex",
				Pattern:     toolNameExactPattern(readonlyPlatformTools),
				Action:      "allow",
				Message:     "Read-only platform tool allowed by the readonly-platform rule pack",
			},
		},
	},
	{
		Name:        RulePackPassiveRecon,
		Description: "Allow run_tool for the passive recon manifests only: dig, whois, dnsx, subfinder, httpx.",
		Tools:       passiveReconTools,
		Rules: []db.InterceptRule{
			{
				Name:        "[Pack] Passive recon manifests",
				Priority:    50,
				MatchTarget: "tool_input",
				MatchType:   "regex",
				Pattern:     `"tool"\s*:\s*"(?:` + joinAlternation(passiveReconTools) + `)"`,
				Action:      "allow",
				Message:     "Passive reconnaissance manifest allowed by the passive-recon rule pack",
			},
		},
	},
}

// toolNameExactPattern anchors an alternation so a longer custom tool name
// that merely contains a listed one does not match.
func toolNameExactPattern(names []string) string {
	return `^(?:` + joinAlternation(names) + `)$`
}

func joinAlternation(names []string) string {
	out := ""
	for i, n := range names {
		if i > 0 {
			out += "|"
		}
		out += n
	}
	return out
}

// HasRulePack reports whether name is a code-defined pack.
func HasRulePack(name string) bool {
	for _, p := range RulePacks {
		if p.Name == name {
			return true
		}
	}
	return false
}
