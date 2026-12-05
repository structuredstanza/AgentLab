package traffic

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestRewriteAppliedAndMarked: an enabled rule edits the request before it is
// forwarded, and the stored exchange is marked as rewritten. A disabled rule of
// the same shape does nothing.
func TestRewriteAppliedAndMarked(t *testing.T) {
	var gotHeader, gotBody string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotHeader = r.Header.Get("X-Rewrite")
		gotBody = string(body)
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()

	rc := startRecorder(t, newGatewayHook(t))
	if _, err := rc.tr.CreateRewriteRule(RewriteRule{
		Name: "rewrite-body", Enabled: true, MatchHost: "127.0.0.1", MatchPath: "/rw",
		SetHeaders: map[string]string{"X-Rewrite": "yes"}, BodyFind: "old", BodyReplace: "new",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rc.tr.CreateRewriteRule(RewriteRule{
		Name: "disabled", Enabled: false, MatchHost: "127.0.0.1", MatchPath: "/off",
		SetHeaders: map[string]string{"X-Disabled": "yes"},
	}); err != nil {
		t.Fatal(err)
	}

	target := origin.URL + "/rw?x=1"
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader([]byte("old body")))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rc.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if gotHeader != "yes" || gotBody != "new body" {
		t.Fatalf("origin saw header %q body %q", gotHeader, gotBody)
	}

	rows, _, err := rc.tr.Page(PageQuery{Host: "127.0.0.1"}, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	for _, row := range rows {
		if strings.Contains(row.URL, "/rw") {
			id = row.ID
		}
	}
	if id == "" {
		t.Fatalf("rewritten exchange not recorded: %+v", rows)
	}
	_, stored, err := rc.tr.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stored, rewriteMarkerPrefix+"rewrite-body") {
		t.Fatalf("stored response is not marked as rewritten:\n%s", stored)
	}

	// The disabled rule must not touch the next request.
	gotHeader = ""
	resp, err = rc.client.Get(origin.URL + "/off")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if gotHeader == "yes" {
		t.Fatal("disabled rule was applied")
	}
}

// TestRewriteRulesOnlyEnabled: a rule stored disabled never enters the snapshot.
func TestRewriteRulesOnlyEnabled(t *testing.T) {
	tr := openTestTraffic(t)
	if _, err := tr.CreateRewriteRule(RewriteRule{Name: "off", MatchHost: "x.test", SetHeaders: map[string]string{"X-A": "1"}}); err != nil {
		t.Fatal(err)
	}
	if snap := tr.rewriteRules.Load(); snap != nil && len(snap.rules) != 0 {
		t.Fatalf("disabled rule compiled into the snapshot: %+v", snap.rules)
	}
	rules, err := tr.RewriteRules()
	if err != nil || len(rules) != 1 || rules[0].Enabled {
		t.Fatalf("listed rules = %+v, err %v", rules, err)
	}
}
