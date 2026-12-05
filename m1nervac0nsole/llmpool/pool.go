package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/structuredstanza/norma/llm"
)

// Member is one LLM profile in the chain, already built into a provider (wrapped
// with the recorder by the caller, so a failed attempt is still recorded under
// its own profile name).
type Member struct {
	ID       int64  // llm_profiles.id
	Name     string // profile name, for logs / UI
	Model    string
	Format   string // "anthropic" | "openai"
	Priority int    // the profile's configured priority (display only)
	Active   bool   // is_default (display only)
	// Rank is the ordering key the caller assigned: higher goes first, and members
	// sharing a Rank take turns leading (load-spreading across duplicate keys).
	// The caller encodes "active profile heads the chain" as a Rank above every
	// user-settable priority, so this type needs no policy of its own.
	Rank int
	// WindowTokens is the profile's context window in tokens. A member whose
	// window can't hold the request is skipped rather than made to fail on it.
	WindowTokens int
	Prov         llm.Provider
}

// RankActive is the Rank the caller gives the chain head (the active profile, or
// an explicitly bound one) so it always outranks any configured priority.
const RankActive = int(^uint(0)>>1) - 1

// ErrExhausted is returned when every member of the chain failed.
var ErrExhausted = errors.New("LLM fallback chain: no usable configurations are available")

// PoolStats holds lightweight atomic counters for pool failover and breaker
// observability.
type PoolStats struct {
	Requests       int64
	Failovers      int64
	Trips          int64
	HalfOpenProbes int64
	Exhausted      int64
}

// Pool is an llm.Provider that fails over across an ordered chain of members.
// It is safe for concurrent use: members are immutable after construction and
// all mutable state lives in the shared Registry.
type Pool struct {
	members []*Member // in chain order (active first, then priority DESC)
	health  *Registry
	rr      atomic.Uint64 // rotates the starting point within an equal-priority group

	requests       atomic.Int64
	failovers      atomic.Int64
	trips          atomic.Int64
	halfOpenProbes atomic.Int64
	exhausted      atomic.Int64
}

// Stats returns a snapshot of pool failover and breaker counters.
func (p *Pool) Stats() PoolStats {
	return PoolStats{
		Requests:       p.requests.Load(),
		Failovers:      p.failovers.Load(),
		Trips:          p.trips.Load(),
		HalfOpenProbes: p.halfOpenProbes.Load(),
		Exhausted:      p.exhausted.Load(),
	}
}

// New builds a Pool over members (already in chain order). Returns nil when the
// chain is empty. A single-member chain is still a valid Pool — it just behaves
// exactly like the bare provider.
func New(members []*Member, health *Registry) *Pool {
	if len(members) == 0 {
		return nil
	}
	if health == nil {
		health = NewRegistry(nil, nil)
	}
	return &Pool{members: members, health: health}
}

// Members returns the chain in order (read-only).
func (p *Pool) Members() []*Member { return p.members }

// Head returns the first member of the chain.
func (p *Pool) Head() *Member { return p.members[0] }

func (p *Pool) RequiresComplete() bool {
	for _, member := range p.members {
		if llm.RequiresComplete(member.Prov) {
			return true
		}
	}
	return false
}

// Stream implements llm.Provider with failover.
//
// The one hard rule: a member may only be abandoned BEFORE it has yielded any
// event. Once text or a tool_use has reached the caller, re-sending the same
// request to another model would duplicate output and corrupt the conversation
// history — so a mid-stream failure is surfaced as-is and left to the agent
// harness's resume logic. Fortunately the failures this exists for (402 no
// credit, 401 bad key, 429, 5xx) all surface during request establishment,
// before the body is read, so they always land in the safe window.
func (p *Pool) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.requests.Add(1)
	order, releaseProbes := p.orderWithLeases(req)
	return func(yield func(llm.StreamEvent, error) bool) {
		defer releaseProbes()
		var lastErr error
		for i, m := range order {
			start := time.Now()
			emitted := false
			var failed error
			for ev, err := range m.Prov.Stream(ctx, req) {
				if errors.Is(err, llm.ErrHistoryRejected) {
					yield(llm.StreamEvent{}, err)
					return
				}
				if err != nil && !emitted && shouldFailover(ctx, err) {
					failed = err
					break // safe window: nothing reached the caller yet
				}
				emitted = true
				if !yield(ev, err) {
					return // caller stopped consuming (cancel / early exit)
				}
				if err != nil {
					return // terminal error already handed to the caller
				}
			}
			if failed == nil {
				p.health.Pass(m.ID) // completed (or failed in a non-failover way)
				return
			}
			lastErr = failed
			hard := isHardFailure(failed)
			durMS := time.Since(start).Milliseconds()
			if p.health.Trip(m.ID, trimErr(failed), hard) {
				p.trips.Add(1)
				log.Printf("[llmpool] configuration %q(%s) id=%d status=%d hard=%t duration_ms=%d circuit breaker tripped: %s",
					m.Name, m.Model, m.ID, statusOf(failed), hard, durMS, trimErr(failed))
			}
			if i+1 < len(order) {
				p.failovers.Add(1)
				n := order[i+1]
				log.Printf("[llmpool] LLM failover: %q(%s) id=%d → %q(%s) id=%d, status=%d duration_ms=%d reason: %s",
					m.Name, m.Model, m.ID, n.Name, n.Model, n.ID, statusOf(failed), durMS, trimErr(failed))
			}
		}
		p.exhausted.Add(1)
		if lastErr == nil {
			lastErr = ErrExhausted
		}
		log.Printf("[llmpool] fallback chain exhausted (all %d configurations failed); last error: %s", len(order), trimErr(lastErr))
		yield(llm.StreamEvent{}, fmt.Errorf("%w: %v", ErrExhausted, lastErr))
	}
}

// Complete implements llm.Provider with failover for non-streaming calls. A
// non-streaming request is atomic — it never delivers partial output — so every
// failover-eligible failure lands in the safe window and the next member can be
// tried without risk of duplicated output. Mirrors Stream's health-tripping and
// chain-exhaustion behavior.
func (p *Pool) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.requests.Add(1)
	order, releaseProbes := p.orderWithLeases(req)
	defer releaseProbes()
	var lastErr error
	for i, m := range order {
		start := time.Now()
		msg, sr, usage, err := m.Prov.Complete(ctx, req)
		if errors.Is(err, llm.ErrHistoryRejected) {
			return llm.Message{}, "", llm.Usage{}, err
		}
		if err == nil {
			p.health.Pass(m.ID)
			return msg, sr, usage, nil
		}
		if !shouldFailover(ctx, err) {
			// Non-failover error (e.g. ctx cancel, deterministic 4xx): surface as-is
			// without tripping or clearing health, matching Stream's non-failover path.
			return llm.Message{}, "", llm.Usage{}, err
		}
		lastErr = err
		hard := isHardFailure(err)
		durMS := time.Since(start).Milliseconds()
		if p.health.Trip(m.ID, trimErr(err), hard) {
			p.trips.Add(1)
			log.Printf("[llmpool] configuration %q(%s) id=%d status=%d hard=%t duration_ms=%d circuit breaker tripped: %s",
				m.Name, m.Model, m.ID, statusOf(err), hard, durMS, trimErr(err))
		}
		if i+1 < len(order) {
			p.failovers.Add(1)
			n := order[i+1]
			log.Printf("[llmpool] LLM failover: %q(%s) id=%d → %q(%s) id=%d, status=%d duration_ms=%d reason: %s",
				m.Name, m.Model, m.ID, n.Name, n.Model, n.ID, statusOf(err), durMS, trimErr(err))
		}
	}
	p.exhausted.Add(1)
	if lastErr == nil {
		lastErr = ErrExhausted
	}
	log.Printf("[llmpool] fallback chain exhausted (all %d configurations failed); last error: %s", len(order), trimErr(lastErr))
	return llm.Message{}, "", llm.Usage{}, fmt.Errorf("%w: %v", ErrExhausted, lastErr)
}

// orderWithLeases picks the members to try, in order: skip those in a cooling-off
// window (or currently held by another half-open probe) and those whose context
// window can't hold this request, then rotate within each equal-priority group.
// Never returns an empty slice — if everything is filtered out, the head of the
// chain is tried anyway, since stalling the engine is worse than one more failed request.
func (p *Pool) orderWithLeases(req llm.CompletionRequest) ([]*Member, func()) {
	est := estimateTokens(req)
	var open []*Member
	var releases []func()
	for _, m := range p.members {
		if m.WindowTokens > 0 && est > m.WindowTokens {
			continue // would 400 on length — not a useful failover target
		}
		skip, halfOpen, rel := p.health.TryAcquire(m.ID)
		if skip {
			continue
		}
		if halfOpen {
			p.halfOpenProbes.Add(1)
		}
		if rel != nil {
			releases = append(releases, rel)
		}
		open = append(open, m)
	}
	releaseAll := func() {
		for _, rel := range releases {
			rel()
		}
	}
	if len(open) == 0 {
		return p.members[:1], releaseAll // last resort: probe the head rather than stall
	}
	return rotateGroups(open, p.rr.Add(1)-1), releaseAll
}

// rotateGroups rotates each run of equal-ranked members by n, so profiles sharing
// a priority take turns going first (free load-spreading across duplicate keys).
// The chain head has its own Rank and always stays at the front.
func rotateGroups(in []*Member, n uint64) []*Member {
	out := make([]*Member, 0, len(in))
	for i := 0; i < len(in); {
		j := i + 1
		for j < len(in) && in[j].Rank == in[i].Rank {
			j++
		}
		g := in[i:j]
		if len(g) > 1 {
			off := int(n % uint64(len(g)))
			for k := range g {
				out = append(out, g[(k+off)%len(g)])
			}
		} else {
			out = append(out, g...)
		}
		i = j
	}
	return out
}

// statusRe pulls the HTTP status out of the SDK's error text, which is formatted
// as "<prefix>: status <code>: <body>" (norma/llm/retry.go). The SDK exposes no
// typed error, so the string is what we have.
var statusRe = regexp.MustCompile(`status (\d{3})`)

// statusOf returns the HTTP status carried by err, or 0 if it isn't one.
func statusOf(err error) int {
	m := statusRe.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	code, _ := strconv.Atoi(m[1])
	return code
}

// shouldFailover reports whether err justifies trying the next profile.
//
// Never fails over on context cancellation — that's the user stopping a task or a
// task-level timeout, and burning a backup key on it would both waste credit and
// pollute the run's termination diagnosis. A 400 fails over only when it is a
// provider content/safety refusal: a different model may accept the same
// request. A malformed or over-long 400 fails identically everywhere.
func shouldFailover(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	switch code := statusOf(err); {
	case code == 0:
		return true // no status → transport-level failure (reset / DNS / timeout)
	case code == 400:
		// A provider content/safety refusal is NOT "identical everywhere": a
		// non-refusing fallback model may well accept the same request.
		return isContentPolicyRefusal(err)
	case code == 401, code == 402, code == 403, code == 404, code == 408, code == 429:
		return true
	case code >= 500:
		return true
	}
	return false
}

// isContentPolicyRefusal reports whether a 400 is a provider content/safety
// refusal (which a different model may not share) rather than a malformed
// request. It matches the specific error codes providers return when they
// decline a prompt, not loose words: OpenAI's safety_identifier parameter or
// Gemini's safety_settings must not trigger failover.
func isContentPolicyRefusal(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, code := range []string{
		"cyber_policy",             // OpenAI offensive-security refusal
		"content_policy_violation", // OpenAI moderation refusal
		"invalid_prompt",           // OpenAI flagged-prompt refusal
		"content_filter",           // Azure OpenAI content filter
	} {
		if strings.Contains(s, code) {
			return true
		}
	}
	return false
}

// isHardFailure reports whether the failure is deterministic (the profile will
// keep failing until a human fixes it) rather than transient. Hard failures open
// the breaker on the first occurrence.
func isHardFailure(err error) bool {
	switch statusOf(err) {
	case 401, 402, 403, 404:
		return true
	}
	return false
}

// RecordAttempt notes one provider call's outcome against the profile that
// served it, using the same policy as the failover pool. The pool records its
// own members' attempts; hosts that use a bare provider (failover off) call
// this so the shared breaker still learns which profiles are broken.
func RecordAttempt(reg *Registry, id int64, err error) (tripped bool) {
	if reg == nil || id == 0 {
		return false
	}
	if err == nil {
		reg.Pass(id)
		return false
	}
	if !shouldFailover(context.Background(), err) {
		return false // malformed request / cancellation: neither a success nor a trip
	}
	return reg.Trip(id, trimErr(err), isHardFailure(err))
}

// trimErr shortens an error for logs/UI — provider bodies can be long.
// Provider error bodies are copied verbatim into the error by the transport, and
// this string is persisted to llm_health and served to the UI as last_error. An
// upstream that echoes the credential back (OpenAI's "Incorrect API key provided:
// sk-…", a Gemini ?key= URL, a validation error quoting the request) would store
// it in the database and display it, so credential shapes are scrubbed first.
var secretShapes = []*regexp.Regexp{
	regexp.MustCompile(`sk-[A-Za-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`(?i)\b(x-api-key|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|token|secret|key)"?\s*[=:]\s*"?[A-Za-z0-9._~+/=-]{8,}`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
}

func redactSecrets(s string) string {
	for _, re := range secretShapes {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			if i := strings.IndexAny(m, "=:"); i >= 0 {
				return m[:i+1] + " [REDACTED]"
			}
			return "[REDACTED]"
		})
	}
	return s
}

func trimErr(err error) string {
	s := redactSecrets(strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " ")))
	if len(s) > 300 {
		cut := 300
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return s
}

// estimateTokens roughly sizes a request so members whose context window clearly
// can't hold it are skipped. Deliberately crude (~3.5 chars/token) and biased to
// over-estimate slightly; it only needs to tell "fits" from "nowhere near".
func estimateTokens(req llm.CompletionRequest) int {
	n := 0
	for _, s := range req.System {
		n += len(s)
	}
	for _, m := range req.Messages {
		n += blocksLen(m.Content)
	}
	for _, t := range req.Tools {
		// InputSchema is a decoded map, so its serialized size isn't available
		// cheaply — charge a flat ~120 chars per declared property instead.
		propCount := len(t.InputSchema)
		if props, ok := t.InputSchema["properties"].(map[string]any); ok {
			propCount = len(props)
		}
		n += len(t.Name) + len(t.Description) + propCount*120
	}
	return n * 2 / 7 // ≈ len/3.5
}

func blocksLen(bs []llm.ContentBlock) int {
	n := 0
	for _, b := range bs {
		n += len(b.Text) + len(b.Thinking) + len(b.Input) + len(b.Name)
		if len(b.Content) > 0 {
			n += blocksLen(b.Content)
		}
	}
	return n
}
