package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

// The model-facing refusal carries at most maxModelReasonRunes of the reason;
// a rule or judge message can be arbitrarily long. The stored audit row is not
// touched by this cut (it is written from Decision.Message, never from here).
func TestSystemBlockMessageCapsReason(t *testing.T) {
	long := strings.Repeat("x", maxModelReasonRunes+1000)
	got := systemBlockMessage(long)
	if n := strings.Count(got, "x"); n != maxModelReasonRunes {
		t.Fatalf("model-facing reason kept %d runes, want %d", n, maxModelReasonRunes)
	}
	if !strings.Contains(got, "reason truncated") {
		t.Fatal("a truncated reason must say so")
	}
	short := systemBlockMessage("rule says no")
	if !strings.Contains(short, "rule says no") {
		t.Fatalf("a short reason was altered: %q", short)
	}
}

// d[::2] is a range expression, not the unspecified IPv6 host: its "::" must
// not become an asset. A bracketed address in a URL is still extracted.
func TestAssetsInIgnoresIPv6InsideIdentifier(t *testing.T) {
	got := assetsIn(json.RawMessage(`{"command":"s=x[d[::2]]; echo $s"}`))
	for _, a := range got {
		if strings.Contains(a, ":") {
			t.Fatalf("d[::2] extracted the host %q: %q", a, got)
		}
	}
	got = assetsIn(json.RawMessage(`{"command":"curl http://[::2]:8080/"}`))
	found := false
	for _, a := range got {
		if a == "::2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("a bracketed IPv6 host stopped being extracted: %q", got)
	}
}
