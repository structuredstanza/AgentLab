package llmpool

import (
	"context"
	"fmt"
	"testing"
)

// A 400 that names a provider content/safety refusal is worth trying on the
// next profile: a different model may accept what this one declined. A
// malformed request 400 still fails identically everywhere.
func TestShouldFailoverOnContentPolicyRefusal(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"openai cyber_policy", fmt.Errorf(`openai: status 400: {"error":{"code":"cyber_policy"}}`), true},
		{"openai moderation", fmt.Errorf("openai: status 400: content_policy_violation"), true},
		{"openai invalid_prompt", fmt.Errorf(`openai: status 400: {"code":"invalid_prompt"}`), true},
		{"azure content_filter", fmt.Errorf(`azure: status 400: {"code":"content_filter"}`), true},
		{"malformed request", fmt.Errorf("openai: status 400: invalid safety_identifier"), false},
		{"over-long request", fmt.Errorf("openai: status 400: maximum context length exceeded"), false},
	}
	for _, tc := range tests {
		if got := shouldFailover(context.Background(), tc.err); got != tc.want {
			t.Errorf("%s: shouldFailover=%v, want %v", tc.name, got, tc.want)
		}
	}
}

// A bare provider (failover off) still feeds the shared breaker through
// RecordAttempt, keyed by the profile that served the call.
func TestRecordAttemptTracksABareProvidersHealth(t *testing.T) {
	reg := NewRegistry(nil, nil)
	if !RecordAttempt(reg, 7, fmt.Errorf("openai: status 402: insufficient_quota")) {
		t.Fatal("a hard failure must trip the breaker")
	}
	if st := reg.Get(7); !st.Open() {
		t.Fatalf("profile 7 state=%+v, want an open breaker", st)
	}
	RecordAttempt(reg, 7, nil)
	if st := reg.Get(7); st.Fails != 0 || !st.OpenUntil.IsZero() {
		t.Fatalf("a success must clear the breaker, got %+v", st)
	}
	RecordAttempt(reg, 7, fmt.Errorf("openai: status 400: malformed request"))
	if st := reg.Get(7); !st.OpenUntil.IsZero() || st.Fails != 0 {
		t.Fatalf("a malformed request must neither trip nor count as success, got %+v", st)
	}
}
