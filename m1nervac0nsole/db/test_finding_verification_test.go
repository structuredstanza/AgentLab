package db

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
)

// bindVerificationBody binds one response snapshot with the given role to a
// finding and returns its snapshot ID so the fake reader can serve the bytes.
func bindVerificationBody(t *testing.T, d *DB, findingID int64, role, respHead string, body []byte) string {
	t.Helper()
	snap := TrafficEvidenceSnapshot{
		SourceTrafficID: fmt.Sprintf("verification-%d-%d", findingID, len(body)),
		CapturedAt:      1, URL: "https://target.test/proof", Method: "GET", Status: 200,
		ContentType: "text/html", RespHead: respHead,
		ReqHash: strings.Repeat("0", 64), RespHash: strings.Repeat("1", 64),
		ReqLen: 0, RespLen: int64(len(body)),
	}
	snap = snap.Normalize()
	snap.ID = TrafficSnapshotID(snap)
	err := d.WithEvidenceTx(context.Background(), func(tx *sql.Tx) error {
		if err := InsertEvidenceSnapshotTx(tx, snap); err != nil {
			return err
		}
		return AddFindingTrafficTx(tx, findingID, []PreparedTrafficEvidence{{
			Ref: TrafficRef{TrafficID: snap.SourceTrafficID, Role: role}, Snapshot: snap,
		}})
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap.ID
}

func gzipBytes(t *testing.T, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// S1 upstream rules: verified only with a bound proof/verification response,
// poe L3+, and every supplied quote of 8+ normalized runes found verbatim in a
// bound body. Missing quotes/short quotes/low poe stay unverified; a supplied
// quote that is not found is the only failed verdict.
func TestVerifyFindingS1Quotes(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })

	const quote = "admin panel leaks the secret token"
	const html = "<html>admin panel leaks the secret token</html>"
	cases := []struct {
		name   string
		quotes []string
		poe    int
		role   string
		head   string
		body   []byte
		bind   bool
		want   string
	}{
		{"quote present L3", []string{quote}, 3, "proof", "Content-Type: text/html\r\n", []byte(html), true, VerificationVerified},
		{"quote only in gzip body", []string{quote}, 3, "verification", "Content-Encoding: gzip\r\n", gzipBytes(t, html), true, VerificationVerified},
		{"empty body fails a supplied quote", []string{quote}, 3, "proof", "", nil, true, VerificationFailed},
		{"no quotes stays unverified", nil, 3, "proof", "", []byte(html), true, VerificationUnverified},
		{"short quote stays unverified", []string{"x7"}, 3, "proof", "", []byte("x7"), true, VerificationUnverified},
		{"POE below L3 stays unverified", []string{quote}, 2, "proof", "", []byte(html), true, VerificationUnverified},
		{"baseline only is not proof", []string{quote}, 3, "baseline", "", []byte(html), true, VerificationUnverified},
		{"one missing quote fails", []string{quote, "second proof line absent"}, 3, "proof", "", []byte(html), true, VerificationFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fid, err := d.AddFinding(0, 0, "verify-test", tc.name, "high", "summary", "poc", "worker", nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = d.DeleteFinding(fid) })
			if err := d.SetFindingProof(context.Background(), fid, tc.quotes, tc.poe); err != nil {
				t.Fatal(err)
			}
			bodies := map[string][]byte{}
			if tc.bind {
				bodies[bindVerificationBody(t, d, fid, tc.role, tc.head, tc.body)] = tc.body
			}
			status, note, err := d.VerifyFinding(context.Background(), fid, func(s TrafficEvidenceSnapshot) ([]byte, error) {
				return bodies[s.ID], nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if status != tc.want {
				t.Fatalf("status=%q note=%q, want %q", status, note, tc.want)
			}
			var stored, storedNote string
			if err := d.QueryRow(`SELECT verification_status, verification_note FROM findings WHERE id=$1`, fid).Scan(&stored, &storedNote); err != nil {
				t.Fatal(err)
			}
			if stored != tc.want || storedNote != note {
				t.Fatalf("stored = %q/%q, want %q/%q", stored, storedNote, tc.want, note)
			}
		})
	}
}

// A completed retest is proof: reproduced upgrades verification, while fixed
// and inconclusive only add a note and keep the status.
func TestRetestResultUpdatesVerification(t *testing.T) {
	d, fid := retestDB(t)
	ctx := context.Background()

	check := func(verdict, wantStatus, wantNote string) {
		t.Helper()
		if _, err := d.Exec(`UPDATE findings SET verification_status='unverified', verification_note='' WHERE id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		r, _, created, err := d.CreateFindingRetest(ctx, fid, "")
		if err != nil || !created {
			t.Fatalf("create retest: %v created=%t", err, created)
		}
		if _, err := d.StartFindingRetest(ctx, r.ID); err != nil {
			t.Fatal(err)
		}
		if err := d.RecordFindingRetestResult(ctx, *r.ConversationID, verdict, "summary "+verdict, "evidence "+verdict); err != nil {
			t.Fatal(err)
		}
		if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
			t.Fatal(err)
		}
		var status, note string
		if err := d.QueryRow(`SELECT verification_status, verification_note FROM findings WHERE id=$1`, fid).Scan(&status, &note); err != nil {
			t.Fatal(err)
		}
		if status != wantStatus || !strings.Contains(note, wantNote) {
			t.Fatalf("%s: verification=%q note=%q, want %q containing %q", verdict, status, note, wantStatus, wantNote)
		}
	}
	check("reproduced", VerificationVerified, "reproduced by retest")
	check("fixed", VerificationUnverified, "reported fixed")
	check("inconclusive", VerificationUnverified, "inconclusive")
}
