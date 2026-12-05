package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/limits"
)

func profile(t *testing.T, name string) limits.NoiseProfile {
	t.Helper()
	p, ok := limits.NoiseProfileByName(name)
	if !ok {
		t.Fatalf("unknown profile %q", name)
	}
	return p
}

// TestPacePoliteRespectsRate pins the sustained per-host rate: four requests at
// five per second cannot finish sooner than three 200 ms gaps.
func TestPacePoliteRespectsRate(t *testing.T) {
	p := NewPacer(profile(t, "polite"))
	p.rand = func() float64 { return 0 }
	start := time.Now()
	for range 4 {
		release, err := p.Acquire(context.Background(), "example.com")
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		release()
	}
	elapsed := time.Since(start)
	if elapsed < 450*time.Millisecond {
		t.Fatalf("four polite requests took %v, want at least 450ms", elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("four polite requests took %v, want well under 2s", elapsed)
	}
	if _, hosts := p.Snapshot(); len(hosts) != 1 || hosts[0].Sent != 4 {
		t.Fatalf("snapshot = %+v, want one host with four sent", hosts)
	}
}

// TestPaceOffAddsNoLatency pins that the default profile never sleeps.
func TestPaceOffAddsNoLatency(t *testing.T) {
	p := NewPacer(limits.NoiseProfile{})
	p.sleep = func(context.Context, time.Duration) error {
		t.Fatal("the off profile slept")
		return nil
	}
	start := time.Now()
	for range 50 {
		release, err := p.Acquire(context.Background(), "example.com")
		if err != nil {
			t.Fatalf("Acquire: %v", err)
		}
		release()
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("the off profile added %v", elapsed)
	}
}

// TestPaceCanonicalHostSharesBucket pins that alternate spellings of one host
// draw from one bucket, while another host starts full.
func TestPaceCanonicalHostSharesBucket(t *testing.T) {
	p := NewPacer(profile(t, "polite"))
	p.rand = func() float64 { return 0 }
	release, err := p.Acquire(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	release()

	start := time.Now()
	release, err = p.Acquire(context.Background(), "EXAMPLE.com.")
	if err != nil {
		t.Fatal(err)
	}
	release()
	if waited := time.Since(start); waited < 150*time.Millisecond {
		t.Fatalf("a differently spelled host waited only %v; the bucket is not shared", waited)
	}

	start = time.Now()
	release, err = p.Acquire(context.Background(), "other.test")
	if err != nil {
		t.Fatal(err)
	}
	release()
	if waited := time.Since(start); waited > 50*time.Millisecond {
		t.Fatalf("an unrelated host waited %v; buckets are not per host", waited)
	}
}

// TestPaceRetryAfterBackoffAppliedAndCapped pins that a 429's Retry-After is
// honored and that an absurd value is cut to the profile cap.
func TestPaceRetryAfterBackoffAppliedAndCapped(t *testing.T) {
	p := NewPacer(profile(t, "polite"))
	p.rand = func() float64 { return 0 }
	now := time.Unix(1000, 0)
	var slept time.Duration
	p.now = func() time.Time { return now }
	p.sleep = func(_ context.Context, d time.Duration) error {
		slept += d
		now = now.Add(d)
		return nil
	}

	p.ObserveResponse("example.com", &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"3600"}}})
	release, err := p.Acquire(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	release()
	if slept != time.Minute {
		t.Fatalf("backoff slept %v, want the 1m cap", slept)
	}

	// A 503 without Retry-After uses the profile default; another host is free.
	slept = 0
	p.ObserveResponse("backed-off.test", &http.Response{StatusCode: http.StatusServiceUnavailable})
	release, err = p.Acquire(context.Background(), "free.test")
	if err != nil {
		t.Fatal(err)
	}
	release()
	if slept != 0 {
		t.Fatalf("an unrelated host slept %v", slept)
	}
	release, err = p.Acquire(context.Background(), "backed-off.test")
	if err != nil {
		t.Fatal(err)
	}
	release()
	if slept != profile(t, "polite").BackoffDefault {
		t.Fatalf("503 backoff slept %v, want %v", slept, profile(t, "polite").BackoffDefault)
	}

	// Only 429 and 503 back off.
	slept = 0
	p.ObserveResponse("example.com", &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{"Retry-After": {"60"}}})
	release, err = p.Acquire(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	release()
	if slept != 0 {
		t.Fatalf("a 403 triggered %v of backoff", slept)
	}
}

// TestPaceInFlightCapBlocksUntilRelease pins the per-host concurrency cap.
func TestPaceInFlightCapBlocksUntilRelease(t *testing.T) {
	p := NewPacer(limits.NoiseProfile{Name: "polite", RPS: 1000, Burst: 1, MaxPerHost: 2, BackoffMax: time.Minute})
	p.rand = func() float64 { return 0 }
	var held []func()
	for range 2 {
		release, err := p.Acquire(context.Background(), "example.com")
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	done := make(chan struct{})
	go func() {
		release, err := p.Acquire(context.Background(), "example.com")
		if err == nil {
			release()
		}
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("a third request passed the two-request in-flight cap")
	case <-time.After(100 * time.Millisecond):
	}
	held[0]()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("releasing a slot did not wake the blocked request")
	}
	held[1]()
}

// TestPaceAppliesOncePerRequestThroughRoundTrip pins the gateway hook: paced
// requests still reach the origin exactly once, and the host bucket sees them.
func TestPaceAppliesOncePerRequestThroughRoundTrip(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	tr := newTestTransport(t, &testSource{st: loopbackState()})
	tr.SetNoiseProfile(profile(t, "polite"))
	tr.pace.rand = func() float64 { return 0 }
	authority := strings.TrimPrefix(srv.URL, "http://")

	start := time.Now()
	for i := range 3 {
		if res := mappedHTTP(t, tr, authority); res.StatusCode != http.StatusNoContent {
			t.Fatalf("request %d: status %d", i, res.StatusCode)
		}
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Fatalf("three polite requests took %v, want at least 300ms", elapsed)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("origin saw %d requests, want 3 (pacing must not duplicate)", got)
	}
	_, hosts := tr.NoiseSnapshot()
	if len(hosts) != 1 || hosts[0].Host != "127.0.0.1" || hosts[0].Sent != 3 {
		t.Fatalf("snapshot = %+v, want one loopback host with three sent", hosts)
	}

	tr.SetNoiseProfile(limits.NoiseProfile{})
	start = time.Now()
	for i := range 20 {
		if res := mappedHTTP(t, tr, authority); res.StatusCode != http.StatusNoContent {
			t.Fatalf("unpaced request %d: status %d", i, res.StatusCode)
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("twenty unpaced requests took %v", elapsed)
	}
}

// TestPaceHonorsRetryAfterThroughRoundTrip pins that a 429's Retry-After is
// picked up from the origin response and applied to the next request.
func TestPaceHonorsRetryAfterThroughRoundTrip(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	tr := newTestTransport(t, &testSource{st: loopbackState()})
	tr.SetNoiseProfile(profile(t, "polite"))
	tr.pace.rand = func() float64 { return 0 }
	authority := strings.TrimPrefix(srv.URL, "http://")

	if res := mappedHTTP(t, tr, authority); res.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("first request: status %d, want 429", res.StatusCode)
	}
	start := time.Now()
	if res := mappedHTTP(t, tr, authority); res.StatusCode != http.StatusNoContent {
		t.Fatalf("second request: status %d, want 204", res.StatusCode)
	}
	if waited := time.Since(start); waited < 900*time.Millisecond {
		t.Fatalf("the request after a 429 waited %v, want about the 1s Retry-After", waited)
	}
}

// TestRetryAfterParsesBothForms pins the header forms, including a stale date.
func TestRetryAfterParsesBothForms(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	if d, ok := retryAfter("7", now); !ok || d != 7*time.Second {
		t.Fatalf("delta-seconds = %v,%v", d, ok)
	}
	future := now.Add(90 * time.Second).UTC().Format(http.TimeFormat)
	if d, ok := retryAfter(future, now); !ok || d != 90*time.Second {
		t.Fatalf("http-date = %v,%v", d, ok)
	}
	past := now.Add(-time.Minute).UTC().Format(http.TimeFormat)
	if d, ok := retryAfter(past, now); !ok || d != 0 {
		t.Fatalf("stale http-date = %v,%v", d, ok)
	}
	if _, ok := retryAfter("soon", now); ok {
		t.Fatal("garbage Retry-After was accepted")
	}
}
