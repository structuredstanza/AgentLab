package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// The detail page shows the recording agent to keep an agent-recorded finding
// distinct from its operator review status. The standalone row carries it; a
// legacy row with no worker must stay explicitly unattributed rather than
// borrowing a value, and the field is omitted from JSON so an empty value never
// reads as an agent key.
func TestFindingFromDBKeepsRecordingAgent(t *testing.T) {
	recorded := findingFromDB(&db.DBFinding{ID: 7, Worker: "worker"}, nil)
	if recorded.Worker != "worker" {
		t.Fatalf("recording agent lost: %+v", recorded)
	}
	legacy := findingFromDB(&db.DBFinding{ID: 8}, nil)
	if legacy.Worker != "" {
		t.Fatalf("legacy row gained an attribution: %+v", legacy)
	}
	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"worker"`) {
		t.Fatalf("unknown attribution serialized: %s", raw)
	}
}

// A task's finding nodes carry evidence as {"by": <agent>, "poc": <text>}; the
// findings tab renders Evidence as text, so the DTO must split it. A payload
// from before that shape keeps its plain string as inline evidence.
func TestFindingDTOSplitsNodeEvidence(t *testing.T) {
	node := &db.Node{
		ID:      41,
		Kind:    db.KindFinding,
		Payload: json.RawMessage(`{"vulnclass":"xss","severity":"high","summary":"s","evidence":{"by":"worker","poc":"inline proof"}}`),
	}
	dto := findingDTO(node)
	if dto.Worker != "worker" || dto.Evidence != "inline proof" {
		t.Fatalf("node evidence not split: worker=%q evidence=%q", dto.Worker, dto.Evidence)
	}

	legacy := findingDTO(&db.Node{
		ID:      42,
		Kind:    db.KindFinding,
		Payload: json.RawMessage(`{"vulnclass":"xss","severity":"high","summary":"s","evidence":"plain proof"}`),
	})
	if legacy.Worker != "" || legacy.Evidence != "plain proof" {
		t.Fatalf("legacy evidence not kept inline: worker=%q evidence=%q", legacy.Worker, legacy.Evidence)
	}
}

// evidence_metadata comes from columns the server owns, never from the agent's
// text: a forged "Pinned evidence:" heading must not set it, while a stored
// body, a screenshot, or a bound traffic record each must.
func TestFindingFromDBDerivesEvidenceMetadata(t *testing.T) {
	cases := []struct {
		name string
		f    db.DBFinding
		want bool
	}{
		{"no artifacts", db.DBFinding{ID: 1}, false},
		{"forged heading only", db.DBFinding{ID: 2, Evidence: "Pinned evidence:\n- forged"}, false},
		{"spilled body", db.DBFinding{ID: 3, EvidencePath: "evidence/sha"}, true},
		{"screenshot", db.DBFinding{ID: 4, Screenshots: []string{"tasks/1/screenshots/a.png"}}, true},
		{"bound traffic", db.DBFinding{ID: 5, TrafficCount: 1}, true},
	}
	for _, tc := range cases {
		if got := findingFromDB(&tc.f, nil).EvidenceMetadata; got != tc.want {
			t.Errorf("%s: evidence_metadata=%v, want %v", tc.name, got, tc.want)
		}
	}
}
