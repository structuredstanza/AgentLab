package traffic

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestCloseClosesProxyAndDB(t *testing.T) {
	tr, err := OpenWithTransport(t.TempDir(), "127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- tr.Start()
	}()
	// Let Start bind the listener, or Close directly if already ready.
	time.Sleep(50 * time.Millisecond)

	if err := tr.Close(); err != nil {
		t.Fatalf("Close() returned error: %v", err)
	}
	if err := tr.DB().Ping(); err == nil {
		t.Fatal("expected DB().Ping() to fail after Close()")
	}
	select {
	case <-errCh:
	case <-time.After(3 * time.Second):
		t.Fatal("Start() did not exit after Close()")
	}
}

func TestSinkRequestheadersNilRawDoesNotPanic(t *testing.T) {
	tr, _ := openTraffic(t)
	s := &sink{t: tr, captureOriginRequest: true}
	f := &mproxy.Flow{
		Request: &mproxy.Request{
			Method: http.MethodGet,
			URL:    &url.URL{Scheme: "https", Host: "example.com", Path: "/"},
			Header: http.Header{},
		},
	}
	s.Requestheaders(f)
}

func TestSpillFailureMarksPartialWithoutCorruptBlob(t *testing.T) {
	tr, dir := openTraffic(t)
	// Block _blobs/sha256 directory creation with a regular file.
	blobsRoot := filepath.Join(dir, "_blobs")
	if err := os.MkdirAll(blobsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blobsRoot, "sha256"), []byte("blocker"), 0o644); err != nil {
		t.Fatal(err)
	}

	payload := bytes.Repeat([]byte("A"), maxInlineBody+1024)
	sb := tr.spill(payload, "text/plain")
	if sb.hash != "" {
		t.Fatalf("expected empty blob hash on spill failure, got %q", sb.hash)
	}
	if sb.partial == "" {
		t.Fatal("expected non-empty partial reason on spill failure")
	}
	if len(sb.inline) != blobPreview {
		t.Fatalf("expected preview of %d bytes, got %d", blobPreview, len(sb.inline))
	}
}

func TestRecordDoesNotBlockBehindReadEvidence(t *testing.T) {
	tr, _ := openTraffic(t)
	if err := tr.RecordExternal(ExternalExchange{
		Method:          "GET",
		URL:             "https://seed.example/item",
		Status:          200,
		RequestHeaders:  map[string]string{"content-type": "text/plain"},
		ResponseHeaders: map[string]string{"content-type": "text/plain"},
		RequestBody:     "req",
		ResponseBody:    "resp",
	}); err != nil {
		t.Fatal(err)
	}
	var seedID string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE host='seed.example' LIMIT 1`).Scan(&seedID); err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	readErr := make(chan error, 1)
	go func() {
		readErr <- tr.ReadEvidence(context.Background(), []string{seedID}, func(ex EvidenceExchange) error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered

	largeBody := bytes.Repeat([]byte("B"), maxInlineBody+2048)
	done := make(chan struct{})
	go func() {
		defer close(done)
		u, _ := url.Parse("https://concurrent.example/big")
		tr.record(&mproxy.Flow{
			Request: &mproxy.Request{
				Method: http.MethodPost,
				Proto:  "HTTP/1.1",
				URL:    u,
				Header: http.Header{"Content-Type": []string{"text/plain"}},
				Body:   []byte("hi"),
			},
			Response: &mproxy.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       largeBody,
			},
		})
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("record() blocked while ReadEvidence callback held read snapshot")
	}
	close(release)
	if err := <-readErr; err != nil {
		t.Fatalf("ReadEvidence failed: %v", err)
	}

	var storedID string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE host='concurrent.example' LIMIT 1`).Scan(&storedID); err != nil {
		t.Fatal(err)
	}
	if strings.Count(storedID, "-") < 2 {
		t.Fatalf("expected bootID-seeded exchange ID format <ts>-<bootID>-<seq>, got %q", storedID)
	}
	stats := tr.Stats()
	if stats.Recorded != 1 || stats.SpilledBlobs != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}
