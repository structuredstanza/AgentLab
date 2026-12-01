package llmrec

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

// The tee mirrors the whole response body into memory and then into a DB text
// column. Nothing bounds it, so a gateway error page or a long stream is
// retained in full — three times over when the transport retries.
func TestCaptureIsBounded(t *testing.T) {
	ctx, c := NewCapture(context.Background())
	_ = ctx

	const bodySize = 32 << 20 // a 32 MiB upstream body
	rc := io.NopCloser(strings.NewReader(strings.Repeat("x", bodySize)))
	tb := c.TeeResponse(502, rc)
	if _, err := io.Copy(io.Discard, tb); err != nil {
		t.Fatal(err)
	}
	got := len(c.RawResponse())
	t.Logf("captured %d bytes of a %d-byte body", got, bodySize)
	if got > 1<<20 {
		t.Fatalf("capture retained %d bytes; want it bounded", got)
	}
	if !strings.Contains(c.RawResponse(), "truncated") {
		t.Errorf("the snapshot does not say it was cut: %q", c.RawResponse()[got-80:])
	}

	// a normal response is kept whole and carries no marker
	_, c2 := NewCapture(context.Background())
	body := strings.Repeat("y", 1000)
	if _, err := io.Copy(io.Discard, c2.TeeResponse(200, io.NopCloser(strings.NewReader(body)))); err != nil {
		t.Fatal(err)
	}
	if got := c2.RawResponse(); !strings.Contains(got, body) || strings.Contains(got, "truncated") {
		t.Fatalf("a small body was altered: %d bytes", len(got))
	}
}

// The bound is a byte count and 3-byte runes do not divide it, so the cut lands
// inside a character. Postgres rejects the insert on that byte (SQLSTATE 22021)
// and the record is lost, so the captured text must stay valid UTF-8.
func TestCaptureCutStaysValidUTF8(t *testing.T) {
	if maxCaptureBytes%3 == 0 {
		t.Fatal("the bound divides evenly by 3, so this test no longer cuts mid-rune")
	}
	_, c := NewCapture(context.Background())
	body := strings.Repeat("€", maxCaptureBytes) // 3 bytes each: 0xE2 0x82 0xAC
	if _, err := io.Copy(io.Discard, c.TeeResponse(200, io.NopCloser(strings.NewReader(body)))); err != nil {
		t.Fatal(err)
	}
	if got := c.RawResponse(); !utf8.ValidString(got) {
		t.Fatalf("captured body ends mid-rune, which Postgres rejects: %q", got[len(got)-8:])
	}
}

func TestCaptureSanitizesNulAndMidBodyInvalidUTF8(t *testing.T) {
	_, c := NewCapture(context.Background())
	c.SetRequest("req\x00\xfftail")
	if got := c.RawRequest(); strings.Contains(got, "\x00") || !utf8.ValidString(got) {
		t.Fatalf("RawRequest not sanitized for Postgres TEXT: %q", got)
	}
	tb := c.TeeResponse(200, io.NopCloser(strings.NewReader("ok\x00mid\xffend")))
	if _, err := io.Copy(io.Discard, tb); err != nil {
		t.Fatal(err)
	}
	_ = tb.Close()
	if got := c.RawResponse(); strings.Contains(got, "\x00") || !utf8.ValidString(got) {
		t.Fatalf("RawResponse not sanitized for Postgres TEXT: %q", got)
	}
	if atts := c.Attempts(); len(atts) != 1 || strings.Contains(atts[0].Body, "\x00") || !utf8.ValidString(atts[0].Body) {
		t.Fatalf("Attempts not sanitized: %+v", atts)
	}
}

func TestCaptureSpillsLargeBodyAndBoundsRawResponse(t *testing.T) {
	spillDir := t.TempDir()
	_, c := NewCaptureWithSpill(context.Background(), spillDir)
	full := strings.Repeat("A", maxCaptureBytes+1024)
	tb := c.TeeResponse(200, io.NopCloser(strings.NewReader(full)))
	if _, err := io.Copy(io.Discard, tb); err != nil {
		t.Fatal(err)
	}
	if err := tb.Close(); err != nil {
		t.Fatal(err)
	}
	if len(c.RawResponse()) > maxCaptureBytes+128 {
		t.Fatalf("RawResponse exceeded bound: %d", len(c.RawResponse()))
	}
	spills := c.Spills()
	if len(spills) != 1 {
		t.Fatalf("Spills() = %+v, want 1 spill", spills)
	}
	data, err := os.ReadFile(filepath.Join(spillDir, spills[0].Path))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != full {
		t.Fatalf("spilled bytes len=%d want %d", len(data), len(full))
	}
}
