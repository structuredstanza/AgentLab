package traffic

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestReplayRequiresSession: replay never dials directly, so an empty proxy URL
// is refused before any request is built.
func TestReplayRequiresSession(t *testing.T) {
	tr := openTestTraffic(t)
	seedExchange(t, tr, "replay-1", "http://example.test/", "GET", "GET / HTTP/1.1\nHost: example.test\n", nil, "HTTP/1.1 200 OK\n", nil, "text/plain")
	if _, err := tr.ReplayRecorded(context.Background(), "replay-1", ""); !errors.Is(err, ErrReplayNoSession) {
		t.Fatalf("empty session err = %v, want ErrReplayNoSession", err)
	}
}

// TestReplayRefusesPreviewOnlyBody: a capture that kept only a preview of the
// request body cannot be replayed faithfully.
func TestReplayRefusesPreviewOnlyBody(t *testing.T) {
	tr := openTestTraffic(t)
	seedExchange(t, tr, "replay-2", "http://example.test/", "POST", "POST / HTTP/1.1\nHost: example.test\n", []byte("short"), "HTTP/1.1 200 OK\n", nil, "text/plain")
	if _, err := tr.db.Exec(`UPDATE exchanges SET req_len=100 WHERE id='replay-2'`); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.ReplayRecorded(context.Background(), "replay-2", "http://127.0.0.1:1"); !errors.Is(err, ErrReplayPreview) {
		t.Fatalf("preview-body err = %v, want ErrReplayPreview", err)
	}
}

// TestReplayThroughGatewayRecordsAndRefusesOutOfScope: a recorded request is
// replayed through the recorder (the only path), reaching an in-scope origin and
// being recorded again; an out-of-scope host is refused by the gateway policy.
func TestReplayThroughGatewayRecordsAndRefusesOutOfScope(t *testing.T) {
	var sawMethod, sawBody string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sawMethod, sawBody = r.Method, string(b)
		_, _ = w.Write([]byte("replayed"))
	}))
	defer origin.Close()

	rc := startRecorder(t, newGatewayHook(t))
	ctx := context.Background()

	seedExchange(t, rc.tr, "replay-in", origin.URL+"/x", "POST",
		"POST /x HTTP/1.1\nHost: "+strings.TrimPrefix(origin.URL, "http://")+"\nContent-Type: text/plain\n",
		[]byte("payload"), "HTTP/1.1 200 OK\n", []byte("ok"), "text/plain")
	res, err := rc.tr.ReplayRecorded(ctx, "replay-in", rc.proxy.String())
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if res.Status != 200 || sawMethod != "POST" || sawBody != "payload" {
		t.Fatalf("replay status %d, origin saw %s %q", res.Status, sawMethod, sawBody)
	}
	// The proxy records the replay like any other exchange.
	if _, total, _ := rc.tr.Page(PageQuery{}, 0, 10); total < 2 {
		t.Fatalf("replayed exchange was not recorded (total %d)", total)
	}

	seedExchange(t, rc.tr, "replay-out", "http://blocked.example.test/x", "GET",
		"GET /x HTTP/1.1\nHost: blocked.example.test\n", nil, "HTTP/1.1 200 OK\n", nil, "text/plain")
	out, outErr := rc.tr.ReplayRecorded(ctx, "replay-out", rc.proxy.String())
	if outErr == nil && out.Status < 400 {
		t.Fatalf("out-of-scope replay was not refused: status %d", out.Status)
	}
}
