package llmrec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

type captureContextKey struct{}

// Capture collects the untouched wire bodies of one logical LLM call. The
// Recorder creates it and puts it on the context; the HTTP transport that norma
// dials through (agent.quotaAwareTransport) finds it there and fills it in.
//
// This exists because everything the Recorder itself sees is already normalized:
// llm.CompletionRequest is re-serialized rather than the body buildBody() sent,
// and the response arrives as decoded StreamEvents, not the SSE frames. For
// debugging a live provider, the bytes on the wire are the only ground truth.
//
// norma's doStream retries the request-establishment phase, so one Stream can
// issue several HTTP attempts. Each attempt is kept: the discarded ones (see
// norma/llm/retry.go, which closes non-final bodies unread) are exactly what
// makes rate-limit and gateway failures diagnosable.
//
// The transport writes from norma's stream-reading goroutine while the Recorder
// snapshots at stream end, so all state is mutex-guarded.
type Capture struct {
	mu       sync.Mutex
	request  string
	spillDir string
	attempts []*attempt
}

// SpillRef describes an oversized response attempt spilled to content-addressed
// storage when raw_response exceeds maxCaptureBytes.
type SpillRef struct {
	Attempt int    `json:"attempt"`
	Status  int    `json:"status"`
	Bytes   int64  `json:"bytes"`
	SHA256  string `json:"sha256"`
	Path    string `json:"path"`
}

// maxCaptureBytes bounds how much of one attempt's body is kept. The body is
// mirrored in memory and then written to llm_records.raw_response, a text
// column, so an unbounded gateway error page or a long stream would be retained
// in full — once per retry — and stored. The head is what diagnoses a failure.
const maxCaptureBytes = 256 << 10

type attempt struct {
	index       int
	status      int
	body        strings.Builder
	truncated   bool
	spillFile   *os.File
	spillTmp    string
	spillHash   hash.Hash
	spillBytes  int64
	spillPath   string
	spillSHA256 string
	spillDone   bool
	spillErr    bool
}

// NewCapture returns a context carrying a fresh Capture, plus the Capture itself.
func NewCapture(ctx context.Context) (context.Context, *Capture) {
	return NewCaptureWithSpill(ctx, "")
}

// NewCaptureWithSpill returns a Capture that spills truncated attempt bodies
// above maxCaptureBytes into spillDir (when non-empty) as <sha256>.raw.
func NewCaptureWithSpill(ctx context.Context, spillDir string) (context.Context, *Capture) {
	c := &Capture{spillDir: strings.TrimSpace(spillDir)}
	return context.WithValue(ctx, captureContextKey{}, c), c
}

// CaptureFrom returns the Capture attached to ctx, or nil when raw capture is
// off. Callers must tolerate nil — recording is a toggle, and non-recorded
// providers dial through the same transport.
func CaptureFrom(ctx context.Context) *Capture {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(captureContextKey{}).(*Capture)
	return c
}

// SetRequest stores the outgoing request body. Retries re-send identical bytes,
// so only the first attempt's body is kept.
func (c *Capture) SetRequest(body string) {
	if c == nil || body == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.request == "" {
		c.request = body
	}
}

// TeeResponse opens a new attempt and wraps rc so everything read from it is
// mirrored into that attempt. It tees rather than reads because a successful
// response is an SSE stream that must keep streaming to the caller.
func (c *Capture) TeeResponse(status int, rc io.ReadCloser) io.ReadCloser {
	if c == nil || rc == nil {
		return rc
	}
	c.mu.Lock()
	a := &attempt{index: len(c.attempts) + 1, status: status}
	c.attempts = append(c.attempts, a)
	c.mu.Unlock()
	return &teeBody{rc: rc, c: c, a: a}
}

// RawRequest returns the request body as sent, or "" if nothing was captured.
func (c *Capture) RawRequest() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return sanitizePGText(c.request)
}

// RawResponse returns the response bytes as received. A single attempt yields
// the untouched original (copy-pasteable straight into a replay); multiple
// attempts are concatenated behind per-attempt header lines so a retry sequence
// stays readable.
func (c *Capture) RawResponse() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch len(c.attempts) {
	case 0:
		return ""
	case 1:
		// A truncated attempt cannot be an untouched original, so say so rather
		// than presenting 256 KiB as the whole body.
		return c.attempts[0].snapshot()
	}
	var b strings.Builder
	for i, a := range c.attempts {
		fmt.Fprintf(&b, "===== attempt %d/%d — HTTP %d =====\n", i+1, len(c.attempts), a.status)
		body := a.snapshot()
		b.WriteString(body)
		if !strings.HasSuffix(body, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// snapshot renders the attempt's body, noting a cut when the bound was hit.
func (a *attempt) snapshot() string {
	body := a.body.String()
	if a.truncated {
		body = trimPartialRune(body) + "… [truncated: response body exceeded " + strconv.Itoa(maxCaptureBytes) + " bytes]"
	}
	return sanitizePGText(body)
}

func sanitizePGText(s string) string {
	if s == "" {
		return ""
	}
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return s
}

// trimPartialRune drops a trailing incomplete UTF-8 sequence. The capture bound
// is a byte count, so the cut lands mid-rune whenever a multi-byte character
// straddles it; Postgres rejects the whole insert on that byte (SQLSTATE 22021),
// losing the record entirely.
func trimPartialRune(s string) string {
	for i := 1; i <= 4 && i <= len(s); i++ {
		b := s[len(s)-i]
		if b < 0x80 {
			return s // ASCII, so the string already ends on a boundary
		}
		if utf8.RuneStart(b) {
			if utf8.FullRune([]byte(s[len(s)-i:])) {
				return s
			}
			return s[:len(s)-i]
		}
	}
	return s
}

// Attempt is one HTTP round trip's status code and response bytes.
type Attempt struct {
	Status int
	Body   string
}

// Attempts returns every round trip in order. Unlike RawResponse — which drops
// the header line for a lone attempt so the bytes stay replayable — this always
// carries the status code, for callers that must report "HTTP 401 + body".
func (c *Capture) Attempts() []Attempt {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Attempt, 0, len(c.attempts))
	for _, a := range c.attempts {
		body := a.body.String()
		if a.truncated {
			body = trimPartialRune(body) + "… [truncated]"
		}
		out = append(out, Attempt{Status: a.status, Body: sanitizePGText(body)})
	}
	return out
}

// Spills finalizes and returns any content-addressed spill files written for
// attempts that exceeded maxCaptureBytes.
func (c *Capture) Spills() []SpillRef {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []SpillRef
	for _, a := range c.attempts {
		a.finalizeSpillLocked(c.spillDir)
		if a.spillDone && a.spillPath != "" {
			out = append(out, SpillRef{
				Attempt: a.index,
				Status:  a.status,
				Bytes:   a.spillBytes,
				SHA256:  a.spillSHA256,
				Path:    filepath.Base(a.spillPath),
			})
		}
	}
	return out
}

func (a *attempt) initSpillLocked(spillDir, prefix string) {
	if spillDir == "" || a.spillErr || a.spillFile != nil {
		return
	}
	if err := os.MkdirAll(spillDir, 0o700); err != nil {
		a.spillErr = true
		return
	}
	f, err := os.CreateTemp(spillDir, ".spill-*.tmp")
	if err != nil {
		a.spillErr = true
		return
	}
	h := sha256.New()
	if prefix != "" {
		if _, err := io.WriteString(f, prefix); err != nil {
			_ = f.Close()
			_ = os.Remove(f.Name())
			a.spillErr = true
			return
		}
		_, _ = io.WriteString(h, prefix)
		a.spillBytes += int64(len(prefix))
	}
	a.spillFile = f
	a.spillTmp = f.Name()
	a.spillHash = h
}

func (a *attempt) writeSpillLocked(p []byte) {
	if a.spillFile == nil || a.spillErr || len(p) == 0 {
		return
	}
	if _, err := a.spillFile.Write(p); err != nil {
		_ = a.spillFile.Close()
		_ = os.Remove(a.spillTmp)
		a.spillFile = nil
		a.spillErr = true
		return
	}
	_, _ = a.spillHash.Write(p)
	a.spillBytes += int64(len(p))
}

func (a *attempt) finalizeSpillLocked(spillDir string) {
	if a.spillDone || a.spillFile == nil {
		return
	}
	f := a.spillFile
	tmp := a.spillTmp
	a.spillFile = nil
	a.spillTmp = ""
	if a.spillErr {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	sum := hex.EncodeToString(a.spillHash.Sum(nil))
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		a.spillErr = true
		return
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		a.spillErr = true
		return
	}
	dst := filepath.Join(spillDir, sum+".raw")
	if _, err := os.Stat(dst); err == nil {
		_ = os.Remove(tmp)
	} else if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		a.spillErr = true
		return
	}
	a.spillSHA256 = sum
	a.spillPath = dst
	a.spillDone = true
}

// teeBody mirrors reads into a Capture attempt, guarded by the Capture's mutex
// so a snapshot taken mid-stream never races the writer.
type teeBody struct {
	rc io.ReadCloser
	c  *Capture
	a  *attempt
}

func (t *teeBody) Read(p []byte) (int, error) {
	n, err := t.rc.Read(p)
	if n > 0 {
		t.c.mu.Lock()
		switch {
		case t.a.truncated:
			// already at the DB bound; keep spilling full bytes when configured
			t.a.writeSpillLocked(p[:n])
		case t.a.body.Len()+n > maxCaptureBytes:
			prefix := ""
			if t.c.spillDir != "" && t.a.spillFile == nil && !t.a.spillErr {
				prefix = t.a.body.String()
			}
			if room := maxCaptureBytes - t.a.body.Len(); room > 0 {
				t.a.body.Write(p[:room])
			}
			t.a.truncated = true
			if t.c.spillDir != "" {
				t.a.initSpillLocked(t.c.spillDir, prefix)
				t.a.writeSpillLocked(p[:n])
			}
		default:
			t.a.body.Write(p[:n])
		}
		t.c.mu.Unlock()
	}
	return n, err
}

func (t *teeBody) Close() error {
	t.c.mu.Lock()
	t.a.finalizeSpillLocked(t.c.spillDir)
	t.c.mu.Unlock()
	return t.rc.Close()
}
