package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// A severity the vocabulary does not know must sort after every known one: the
// map's zero value used to rank it with critical.
func TestMarkdownRanksUnknownSeverityLast(t *testing.T) {
	node := func(severity, name string) *db.Node {
		payload, _ := json.Marshal(map[string]any{"name": name, "severity": severity, "summary": name})
		return &db.Node{ID: int64(len(name)), Kind: db.KindFinding, Payload: payload}
	}
	out := Markdown(Input{
		Title:       "severity order",
		GeneratedAt: time.Unix(0, 0),
		Findings: []*db.Node{
			node("severe", "severe one"),
			node("high", "high one"),
			node("medium", "medium one"),
		},
	})
	hi, mid, lo := strings.Index(out, "high one"), strings.Index(out, "medium one"), strings.Index(out, "severe one")
	if hi < 0 || mid < 0 || lo < 0 {
		t.Fatalf("findings missing from report:\n%s", out)
	}
	if !(hi < mid && mid < lo) {
		t.Fatalf("order high=%d medium=%d severe=%d, want unknown severity last", hi, mid, lo)
	}
}
