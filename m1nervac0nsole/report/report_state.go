package report

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// The task-close report is built from the standalone findings table, not the
// exploration graph, because that is where verification and report lifecycle
// live. It keeps the graph report's honesty rules (uncovered assets are stated,
// a failed coverage computation is not a clean scope) and adds what the
// findings table knows: proof strength, verification, counter-evidence and
// whether the stored text still matches the bound evidence.

// FindingRecord is one finding as the task report renders it.
type FindingRecord struct {
	ID                    int64
	VulnClass             string
	Name                  string
	Severity              string
	Summary               string
	Evidence              string
	Report                string
	VerificationStatus    string
	VerificationNote      string
	Counterevidence       string
	ConfidenceRationale   string
	ReportState           string
	DuplicateOf           *int64
	EvidenceVersion       int64
	ReportEvidenceVersion int64
	PoeLevel              int
}

// CoverageRecord is one coverage ledger row.
type CoverageRecord struct {
	Target    string
	Technique string
	Outcome   string
	Note      string
}

// TaskInput bundles the task-close report's data.
type TaskInput struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []FindingRecord
	Coverage    []CoverageRecord
	// Uncovered follows Input.Uncovered's nil/empty distinction.
	Uncovered []UncoveredAsset
}

// ProofStrength grades how well a finding's claim is backed: strong needs a
// passed verification and a graded or bound proof, partial has one of the three,
// weak has none. A PoE grade of 2 or more (or a bound traffic version) is proof
// that the bug was demonstrated, not merely argued.
func ProofStrength(f FindingRecord) string {
	verified := strings.EqualFold(f.VerificationStatus, "verified")
	proven := f.EvidenceVersion > 0 || f.PoeLevel >= 2
	switch {
	case verified && proven:
		return "strong"
	case verified || proven || f.PoeLevel > 0:
		return "partial"
	default:
		return "weak"
	}
}

// reportStateCounts summarizes the findings' report lifecycle.
func reportStateCounts(fs []FindingRecord) map[string]int {
	out := map[string]int{"none": 0, "draft": 0, "final": 0, "stale": 0}
	for _, f := range fs {
		state := strings.ToLower(strings.TrimSpace(f.ReportState))
		if _, ok := out[state]; !ok {
			state = "none"
		}
		out[state]++
	}
	return out
}

// TaskMarkdown renders the task-close report.
func TaskMarkdown(in TaskInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report: %s\n\n", nz(in.Title, "Unnamed task"))
	fmt.Fprintf(&b, "- **Task goal**: %s\n", nz(in.Goal, "(not specified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	states := reportStateCounts(in.Findings)
	verified, failed := 0, 0
	for _, f := range in.Findings {
		switch strings.ToLower(strings.TrimSpace(f.VerificationStatus)) {
		case "verified":
			verified++
		case "failed":
			failed++
		}
	}
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Findings: **%d**\n", len(in.Findings))
	fmt.Fprintf(&b, "- Verified: **%d**, failed verification: **%d**\n", verified, failed)
	fmt.Fprintf(&b, "- Report state: final %d, draft %d, stale %d, not generated %d\n",
		states["final"], states["draft"], states["stale"], states["none"])
	fmt.Fprintf(&b, "- Coverage entries: **%d**\n", len(in.Coverage))
	types := make([]string, 0, len(in.AssetCounts))
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	if len(types) > 0 {
		b.WriteString("- Assets: ")
		for i, t := range types {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")

	fmt.Fprintf(&b, "## Coverage\n\n")
	switch {
	case in.Uncovered == nil:
		b.WriteString("_Coverage could not be determined: the in-scope asset graph could not be built, so this report makes no claim that the scope was covered._\n\n")
	case len(in.Uncovered) == 0:
		b.WriteString("_Every in-scope asset had recorded exploration activity._\n\n")
	default:
		fmt.Fprintf(&b, "**%d in-scope asset(s) had no recorded exploration activity.** No finding is claimed for them; treat them as untested, not as clean.\n\n", len(in.Uncovered))
		for _, a := range in.Uncovered {
			fmt.Fprintf(&b, "- `%s` %s\n", nz(a.Kind, "asset"), a.Label)
		}
		b.WriteString("\n")
	}
	if len(in.Coverage) == 0 {
		b.WriteString("_No coverage entries were recorded: the techniques attempted are unknown, not absent._\n\n")
	} else {
		b.WriteString("| Target | Technique | Outcome | Note |\n|---|---|---|---|\n")
		for _, c := range in.Coverage {
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n",
				mdCell(c.Target), mdCell(c.Technique), mdCell(c.Outcome), mdCell(c.Note))
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(&b, "## Vulnerabilities\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_No vulnerabilities were confirmed this time._\n\n")
	} else {
		fs := append([]FindingRecord(nil), in.Findings...)
		sort.SliceStable(fs, func(i, j int) bool { return sevRankOf(fs[i].Severity) < sevRankOf(fs[j].Severity) })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")),
				nz(f.Name, nz(f.VulnClass, "Unclassified")))
			fmt.Fprintf(&b, "- **Proof strength**: %s (verification: %s, PoE level: %d)\n",
				ProofStrength(f), nz(f.VerificationStatus, "unverified"), f.PoeLevel)
			fmt.Fprintf(&b, "- **Verification**: %s", nz(f.VerificationStatus, "unverified"))
			if note := strings.TrimSpace(f.VerificationNote); note != "" {
				fmt.Fprintf(&b, " - %s", note)
			}
			b.WriteString("\n")
			if r := strings.TrimSpace(f.ConfidenceRationale); r != "" {
				fmt.Fprintf(&b, "- **Confidence**: %s\n", r)
			}
			if c := strings.TrimSpace(f.Counterevidence); c != "" {
				fmt.Fprintf(&b, "- **Counter-evidence**: %s\n", c)
			}
			fmt.Fprintf(&b, "- **Report state**: %s\n", nz(f.ReportState, "none"))
			if f.ReportState == "stale" {
				b.WriteString("- **Warning**: this finding's evidence changed after its report was written; the text below predates the current evidence.\n")
			}
			if f.DuplicateOf != nil {
				fmt.Fprintf(&b, "- **Duplicate of**: finding %d\n", *f.DuplicateOf)
			}
			b.WriteString("\n")
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if report := strings.TrimSpace(f.Report); report != "" {
				fmt.Fprintf(&b, "**Finding report:**\n\n%s\n\n", report)
			} else if poc := strings.TrimSpace(f.Evidence); poc != "" {
				fmt.Fprintf(&b, "**PoC / Evidence:**\n\n```\n%s\n```\n\n", poc)
			}
		}
	}
	b.WriteString("---\n")
	b.WriteString(brandFooter)
	return b.String()
}

// mdCell flattens one table cell: a newline or a pipe would break the row.
func mdCell(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return strings.ReplaceAll(s, "|", `\|`)
}
