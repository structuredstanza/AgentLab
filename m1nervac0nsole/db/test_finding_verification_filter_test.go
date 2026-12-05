package db

import (
	"testing"
)

// The findings list, groups, asset tree and export share FindingFilter.where, so
// filtering on verification_status must select exactly the rows in that state.
func TestFindingFilterVerificationStatus(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	const scope = "verification-filter-scope"
	ids := map[string]int64{}
	for _, state := range []string{VerificationVerified, VerificationFailed, VerificationUnverified} {
		fid, err := d.AddFinding(0, 0, scope, scope+" "+state, "high", "summary", "poc", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFinding(fid) })
		if err := d.SetFindingVerification(fid, state, ""); err != nil {
			t.Fatal(err)
		}
		ids[state] = fid
	}

	for state, wantID := range ids {
		findings, total, err := d.ListFindingsPage(FindingFilter{VulnClass: scope, VerificationStatus: state}, 1, 50)
		if err != nil {
			t.Fatal(err)
		}
		if total != 1 || len(findings) != 1 || findings[0].ID != wantID {
			t.Fatalf("%s filter: total=%d ids=%v, want only %d", state, total, findingIDs(findings), wantID)
		}
	}
	// "all"/empty means no filter on the column.
	if _, total, err := d.ListFindingsPage(FindingFilter{VulnClass: scope}, 1, 50); err != nil || total != 3 {
		t.Fatalf("unfiltered total=%d err=%v, want 3", total, err)
	}
}

func findingIDs(fs []*DBFinding) []int64 {
	out := make([]int64, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.ID)
	}
	return out
}
