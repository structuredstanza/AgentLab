package agent

import (
	"encoding/json"
	"testing"
)

// The S1 declaration is optional: absent fields mean no declaration, blank
// quotes are dropped, and an out-of-range poe level refuses the report.
func TestParseFindingProofArgs(t *testing.T) {
	quotes, poe, err := ParseFindingProofArgs(json.RawMessage(`{"evidence_quotes":["  secret=999  ","","ok"],"poe_level":3}`))
	if err != nil || poe != 3 || len(quotes) != 2 || quotes[0] != "secret=999" || quotes[1] != "ok" {
		t.Fatalf("quotes=%v poe=%d err=%v", quotes, poe, err)
	}
	quotes, poe, err = ParseFindingProofArgs(json.RawMessage(`{"report":"x"}`))
	if err != nil || poe != 0 || len(quotes) != 0 {
		t.Fatalf("absent declaration: quotes=%v poe=%d err=%v", quotes, poe, err)
	}
	if _, _, err := ParseFindingProofArgs(json.RawMessage(`{"poe_level":5}`)); err == nil {
		t.Fatal("poe_level 5 accepted")
	}
	if _, _, err := ParseFindingProofArgs(json.RawMessage(`{"poe_level":-1}`)); err == nil {
		t.Fatal("poe_level -1 accepted")
	}
}
