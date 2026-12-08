package gateway

import (
	"context"
	"math/rand/v2"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/limits"
)

// Pacer is the noise governor: one token bucket, one in-flight cap and one
// backoff deadline per canonical origin host. It runs inside RoundTrip, which
// the recorder calls once per exchange, so a request is paced exactly once.
//
// Every request that reaches an origin passes here, but the profile decides
// whether it waits: off, the governor is a no-op. It is deliberately not a
// security boundary; a client that bypasses the proxy is not paced.
type Pacer struct {
	mu         sync.Mutex
	profile    limits.NoiseProfile
	profilePtr atomic.Pointer[limits.NoiseProfile]
	hosts      map[string]*paceHost
	// notify is closed and replaced on every release when waiters exist, waking
	// goroutines blocked by the in-flight cap.
	notify     chan struct{}
	hasWaiters bool

	// now, rand and sleep are seams for deterministic tests.
	now   func() time.Time
	rand  func() float64
	sleep func(context.Context, time.Duration) error
}

var noopRelease = func() {}

// paceHost is the live state of one canonical host.
type paceHost struct {
	tokens    float64
	last      time.Time
	inflight  int
	sent      int64
	deferred  int64
	backoffs  int64
	notBefore time.Time
}

// PaceHost is one host's pacing counters, as the status API reports them.
type PaceHost struct {
	Host      string    `json:"host"`
	InFlight  int       `json:"inflight"`
	Sent      int64     `json:"sent"`
	Deferred  int64     `json:"deferred"`
	Backoffs  int64     `json:"backoffs"`
	NotBefore time.Time `json:"not_before,omitempty"`
}

// NewPacer returns a governor for a profile. An off profile does nothing.
func NewPacer(p limits.NoiseProfile) *Pacer {
	if p.Name == "" {
		p, _ = limits.NoiseProfileByName("off")
	}
	pacer := &Pacer{
		profile: p,
		hosts:   map[string]*paceHost{},
		notify:  make(chan struct{}),
		now:     time.Now,
		rand:    rand.Float64,
		sleep:   sleepContext,
	}
	pacer.profilePtr.Store(&p)
	return pacer
}

// SetProfile replaces the profile a live governor enforces. Host state and
// counters survive, so switching off resumes at once and switching on paces
// from the current request.
func (p *Pacer) SetProfile(profile limits.NoiseProfile) {
	if profile.Name == "" {
		profile, _ = limits.NoiseProfileByName("off")
	}
	p.mu.Lock()
	p.profile = profile
	p.profilePtr.Store(&profile)
	// A raised in-flight cap may let blocked waiters through.
	if p.hasWaiters && p.notify != nil {
		close(p.notify)
		p.notify = make(chan struct{})
		p.hasWaiters = false
	}
	p.mu.Unlock()
}

// Profile returns the profile currently enforced.
func (p *Pacer) Profile() limits.NoiseProfile {
	if prof := p.profilePtr.Load(); prof != nil {
		return *prof
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.profile
}

// Acquire waits for the host's next request slot and returns the function that
// releases it. The release is idempotent. An error means ctx ended first; the
// request must not be sent (unlike the recorder's pacing, which is advisory).
//
// shortcut: the in-flight slot ends when the response headers arrive, so a long
// response body is not counted; upgrade if body duration must bound load.
func (p *Pacer) Acquire(ctx context.Context, host string) (func(), error) {
	prof := p.Profile()
	if !prof.Enabled() {
		return noopRelease, nil
	}
	key := limits.CanonicalHost(host)
	waited := false
	for {
		if !prof.Enabled() {
			return noopRelease, nil
		}
		p.mu.Lock()
		prof = p.profile
		if !prof.Enabled() {
			p.mu.Unlock()
			return noopRelease, nil
		}
		h, created := p.hostLocked(key)
		now := p.now()
		if created {
			h.tokens, h.last = prof.Burst, now
		}
		if elapsed := now.Sub(h.last); elapsed > 0 {
			h.tokens = min(prof.Burst, h.tokens+elapsed.Seconds()*prof.RPS)
			h.last = now
		}
		h.tokens = min(h.tokens, prof.Burst)

		var (
			wait    time.Duration
			blocked bool
		)
		switch {
		case prof.MaxPerHost > 0 && h.inflight >= prof.MaxPerHost:
			blocked = true
		case now.Before(h.notBefore):
			wait = h.notBefore.Sub(now)
		case h.tokens < 1:
			wait = time.Duration((1-h.tokens)/prof.RPS*float64(time.Second)) + time.Millisecond
		default:
			h.tokens--
			h.inflight++
			if waited {
				h.deferred++
			}
			p.mu.Unlock()
			if j := p.jitter(prof); j > 0 {
				if err := p.sleep(ctx, j); err != nil {
					p.release(key)
					return nil, err
				}
			}
			var once sync.Once
			return func() { once.Do(func() { p.release(key) }) }, nil
		}
		var ch chan struct{}
		if blocked {
			if p.notify == nil {
				p.notify = make(chan struct{})
			}
			ch = p.notify
			p.hasWaiters = true
		}
		p.mu.Unlock()
		waited = true
		if blocked {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ch:
			}
			prof = p.Profile()
			continue
		}
		if err := p.sleep(ctx, wait); err != nil {
			return nil, err
		}
		prof = p.Profile()
	}
}

// ObserveResponse records a 429/503 so later requests to the same host wait out
// the retry window. Retry-After is honored up to the profile cap.
func (p *Pacer) ObserveResponse(host string, res *http.Response) {
	prof := p.Profile()
	if !prof.Enabled() || res == nil || (res.StatusCode != http.StatusTooManyRequests && res.StatusCode != http.StatusServiceUnavailable) {
		return
	}
	delay, ok := retryAfter(res.Header.Get("Retry-After"), p.now())
	if !ok {
		delay = prof.BackoffDefault
	}
	if delay > prof.BackoffMax {
		delay = prof.BackoffMax
	}
	if delay <= 0 {
		return // "retry now" is not a backoff
	}
	key := limits.CanonicalHost(host)
	p.mu.Lock()
	h, _ := p.hostLocked(key)
	if until := p.now().Add(delay); until.After(h.notBefore) {
		h.notBefore = until
	}
	h.backoffs++
	p.mu.Unlock()
}

// Snapshot reports the profile and every known host's counters.
func (p *Pacer) Snapshot() (limits.NoiseProfile, []PaceHost) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]PaceHost, 0, len(p.hosts))
	for host, h := range p.hosts {
		out = append(out, PaceHost{
			Host:      host,
			InFlight:  h.inflight,
			Sent:      h.sent,
			Deferred:  h.deferred,
			Backoffs:  h.backoffs,
			NotBefore: h.notBefore,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return p.profile, out
}

// hostLocked returns the state for a host, creating it. It reports whether it
// was created so the caller can seed the bucket.
func (p *Pacer) hostLocked(host string) (*paceHost, bool) {
	if h := p.hosts[host]; h != nil {
		return h, false
	}
	h := &paceHost{}
	p.hosts[host] = h
	return h, true
}

// release returns one in-flight slot and wakes the waiters it blocked.
func (p *Pacer) release(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	h := p.hosts[host]
	if h == nil {
		return
	}
	h.sent++
	h.inflight--
	if h.inflight <= 0 {
		h.inflight = 0
	}
	if p.hasWaiters && p.notify != nil {
		close(p.notify)
		p.notify = make(chan struct{})
		p.hasWaiters = false
	}
}

// jitter is the random extra delay before a request is sent.
func (p *Pacer) jitter(prof limits.NoiseProfile) time.Duration {
	if prof.Jitter <= 0 || p.rand == nil {
		return 0
	}
	return time.Duration(p.rand() * float64(prof.Jitter))
}

// retryAfter parses the header's delta-seconds or HTTP-date form.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 {
			n = 0
		}
		return time.Duration(n) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d, true
		}
		return 0, true
	}
	return 0, false
}

// SetNoiseProfile makes the transport enforce a noise profile. Called with an
// off profile it stops pacing; nothing is buffered or replayed.
func (t *Transport) SetNoiseProfile(p limits.NoiseProfile) { t.pace.SetProfile(p) }

// NoiseSnapshot reports the enforced profile and each host's pacing counters.
func (t *Transport) NoiseSnapshot() (limits.NoiseProfile, []PaceHost) { return t.pace.Snapshot() }

// sleepContext waits for d or until ctx ends.
func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
