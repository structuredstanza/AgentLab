package server

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// The findings API carries the S1 verification state and the reporter's
// reasoning fields; duplicate_of is a string id and is omitted when absent.
func TestFindingFromDBCarriesVerificationState(t *testing.T) {
	dup := int64(12)
	f := &db.DBFinding{
		ID: 7, Worker: "worker", EvidencePath: "evidence/sha",
		VerificationStatus: db.VerificationFailed, VerificationNote: "quote not found",
		Counterevidence: "tried the default credential", ConfidenceRationale: "observed extraction",
		ReportState: "draft", DuplicateOf: &dup,
		EvidenceQuotes: []string{"secret=999"}, PoeLevel: 3,
	}
	dto := findingFromDB(f, nil)
	if dto.VerificationStatus != db.VerificationFailed || dto.VerificationNote != "quote not found" ||
		dto.Counterevidence != "tried the default credential" || dto.ConfidenceRationale != "observed extraction" ||
		dto.ReportState != "draft" || dto.DuplicateOf != "12" ||
		dto.PoELevel != 3 || len(dto.EvidenceQuotes) != 1 || dto.EvidenceQuotes[0] != "secret=999" {
		t.Fatalf("DTO lost verification fields: %+v", dto)
	}
	if dto.Worker != "worker" || !dto.EvidenceMetadata {
		t.Fatalf("existing finding fields lost: worker=%q evidence_metadata=%t", dto.Worker, dto.EvidenceMetadata)
	}
	raw, err := json.Marshal(dto)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"verification_status":"failed"`, `"verification_note":"quote not found"`,
		`"counterevidence":"tried the default credential"`, `"confidence_rationale":"observed extraction"`,
		`"report_state":"draft"`, `"duplicate_of":"12"`, `"worker":"worker"`, `"evidence_metadata":true`,
		`"poe_level":3`, `"evidence_quotes":["secret=999"]`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("JSON missing %s: %s", key, raw)
		}
	}

	legacy := findingFromDB(&db.DBFinding{ID: 8}, nil)
	if legacy.VerificationStatus != db.VerificationUnverified || legacy.ReportState != "none" || legacy.DuplicateOf != "" {
		t.Fatalf("legacy defaults wrong: %+v", legacy)
	}
	raw, _ = json.Marshal(legacy)
	if strings.Contains(string(raw), `"duplicate_of"`) {
		t.Fatalf("empty duplicate_of serialized: %s", raw)
	}
}

// The findings filter accepts the three verification states, maps "all" to no
// filter, and refuses a value the column cannot hold (400 at the handler).
func TestFindingFilterFromQueryVerificationStatus(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"verified", db.VerificationVerified},
		{"failed", db.VerificationFailed},
		{"unverified", db.VerificationUnverified},
		{"all", ""},
		{"", ""},
	} {
		filter, err := findingFilterFromQuery(url.Values{"verification_status": {tc.raw}})
		if err != nil || filter.VerificationStatus != tc.want {
			t.Fatalf("verification_status=%q: filter=%+v err=%v, want %q", tc.raw, filter, err, tc.want)
		}
	}
	for _, bad := range []string{"bogus", "VERIFIED"} {
		if _, err := findingFilterFromQuery(url.Values{"verification_status": {bad}}); err == nil {
			t.Fatalf("verification_status=%q accepted", bad)
		}
	}
	rec := httptest.NewRecorder()
	if _, ok := (&Server{}).findingFilterOrWrite(rec, url.Values{"verification_status": {"bogus"}}); ok || rec.Code != 400 {
		t.Fatalf("bad verification_status: ok=%t code=%d, want 400", ok, rec.Code)
	}
}

// The approvals list accepts the decided_by filter for a base actor or an
// attributed human subject, and refuses values the column cannot store.
func TestInterceptFilterParamsDecidedBy(t *testing.T) {
	for _, value := range []string{"human", "model", "rule", "system", "human:alice"} {
		filter, err := interceptFilterParams(url.Values{"decided_by": {value}})
		if err != nil || filter.DecidedBy != value {
			t.Fatalf("decided_by=%q: filter=%+v err=%v", value, filter, err)
		}
	}
	for _, value := range []string{"nobody", "human:", "Human"} {
		if _, err := interceptFilterParams(url.Values{"decided_by": {value}}); err == nil {
			t.Fatalf("decided_by=%q accepted", value)
		}
	}
}
