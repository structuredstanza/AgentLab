package gateway

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/net/http2"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/netpolicy"
)

// RoundTrip authorizes the request and forwards it to the origin. It never
// follows a redirect and never returns a transport error to the proxy: a
// refusal or a failure becomes a synthetic response carrying HeaderStage, so
// the recorder stores a classified attempt instead of a bare 502.
func (t *Transport) RoundTrip(ctx context.Context, connCtx *mproxy.ConnContext, req *http.Request) (*http.Response, error) {
	st := t.state(connCtx)
	var (
		s  netpolicy.Session
		ok bool
	)
	if st != nil {
		s, ok = st.session, true
	} else if t.cfg.SessionFor != nil {
		s, ok = t.cfg.SessionFor(req)
	}
	if !ok {
		return failErr(req, noSession(req, "no backend-issued session for this request")), nil
	}
	d := requestDestination(req.URL)
	recorded := t.mapped(s, d.Host)
	if st != nil && (!strings.EqualFold(st.authority, d.Host) || st.port != d.Port ||
		st.recorded != (recorded != nil) || st.recorded && !slices.EqualFunc(st.addrs, recorded, net.IP.Equal)) {
		st = nil // The pinned connection belongs to a different authority or mapping.
	}
	var dec netpolicy.Decision
	if recorded != nil {
		dec = t.cfg.Authorizer.AuthorizeRecorded(ctx, s, d, recorded)
	} else {
		dec = t.cfg.Authorizer.Authorize(ctx, s, d)
		// Check the DNS addresses pinned by CONNECT again in case of a revoke.
		if dec.Allow && st != nil {
			dec = t.cfg.Authorizer.AuthorizeResolved(ctx, s, d, st.addrs)
		}
	}
	if !dec.Allow {
		t.dropSession(s.ID)
		return fail(req, dec.Stage, dec.Reason), nil
	}

	// One pacing point per exchange: the recorder never paces, so a request
	// that reaches this hook has not been delayed before.
	release, err := t.pace.Acquire(ctx, d.Host)
	if err != nil {
		return failErr(req, err), nil
	}
	defer release()

	up, err := t.upstreamFor(ctx, st, s, d, recorded)
	if err != nil {
		return failErr(req, err), nil
	}
	level := MaskUA
	if t.cfg.MaskFor != nil {
		level = t.cfg.MaskFor(s)
	}
	res, err := up.roundTrip(prepare(req, level))
	if err != nil {
		return failErr(req, err), nil
	}
	t.pace.ObserveResponse(d.Host, res)
	return res, nil
}

// upstreamFor returns the origin client for this request: the one bound to the
// intercepted connection when it serves the same authority, otherwise a pooled
// one keyed by session, revision, authority and exit.
func (t *Transport) upstreamFor(ctx context.Context, st *connState, s netpolicy.Session, d netpolicy.Destination, recorded []net.IP) (*upstream, error) {
	var pinned []net.IP
	if st != nil {
		if st.up != nil {
			return st.up, nil
		}
		pinned = st.addrs
	}
	return t.pooled(ctx, s, d, pinned, recorded)
}

// poolKey is the identity a pooled connection belongs to. The TLS profile is
// not a dimension: it is fixed at build time, so it cannot vary in a process.
// Neither is the ALPN: an entry's transport is fixed by the protocol its first
// handshake negotiated, and every redial must negotiate the same one, so a
// single entry can never serve two protocols.
type poolKey struct {
	session   string
	revision  int64
	authority string
	exit      string
}

// poolEntry is one pooled origin client, created on first use.
type poolEntry struct {
	mu       sync.Mutex
	up       *upstream
	recorded []net.IP // Immutable snapshot of the task mapping, nil for DNS.
	resolved []net.IP // Immutable snapshot of DNS answers when recorded is nil.
}

func (e *poolEntry) closeIdle() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.up != nil {
		e.up.closeIdle()
	}
}

// pooled returns the pooled origin client for a destination, dialing and
// handshaking once to learn the ALPN the origin negotiates.
func (t *Transport) pooled(ctx context.Context, s netpolicy.Session, d netpolicy.Destination, pinned, recorded []net.IP) (*upstream, error) {
	key := poolKey{
		session:   s.ID,
		revision:  s.Revision,
		authority: net.JoinHostPort(d.Host, strconv.Itoa(d.Port)),
		exit:      t.Exit().ProxyURL,
	}
	t.mu.Lock()
	e := t.pool[key]
	// Never reuse a client whose dialer pins a different task mapping.
	var stale *poolEntry
	if e == nil || !slices.EqualFunc(e.recorded, recorded, net.IP.Equal) {
		stale = e
		e = &poolEntry{recorded: recorded}
		t.pool[key] = e
	}
	t.mu.Unlock()
	if stale != nil {
		stale.closeIdle()
	}

	// A failed first use leaves no client behind, so drop the placeholder
	// instead of keeping one map entry per destination that never worked.
	drop := func(err error) (*upstream, error) {
		t.mu.Lock()
		if t.pool[key] == e {
			delete(t.pool, key)
		}
		t.mu.Unlock()
		return nil, err
	}

	e.mu.Lock()
	up := e.up
	resolved := e.resolved
	e.mu.Unlock()
	if up != nil {
		// Re-verify cached DNS answers when RoundTrip did not already check st.addrs.
		if recorded == nil && len(pinned) == 0 && len(resolved) > 0 {
			if dec := t.cfg.Authorizer.AuthorizeResolved(ctx, s, d, resolved); !dec.Allow {
				t.dropSession(s.ID)
				return nil, originError(dec)
			}
		}
		return up, nil
	}

	// Authorization runs outside the entry lock: a refusal drops the session's
	// pooled entries, which takes their locks, so holding this one deadlocks.
	addrs := recorded
	if addrs == nil {
		addrs = pinned
	}
	if len(addrs) == 0 {
		var err error
		if addrs, err = t.authorizeResolved(ctx, s, d); err != nil {
			return drop(err)
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.up != nil {
		return e.up, nil
	}
	conn, err := t.dialPinned(ctx, addrs, d.Port)
	if err != nil {
		return drop(err)
	}
	if recorded == nil {
		e.resolved = slices.Clone(addrs)
	}
	// A plaintext destination has no handshake and therefore no ALPN.
	if d.Scheme == "http" {
		e.up = newUpstream("", conn, t.redialFor(s, d, addrs))
		return e.up, nil
	}
	c, state, err := t.handshake(ctx, s, d.Host, conn)
	if err != nil {
		conn.Close()
		return drop(err)
	}
	e.up = newUpstream(state.NegotiatedProtocol, c, t.redialFor(s, d, addrs))
	return e.up, nil
}

// authorizeResolved resolves and judges DNS answers for a pooled client when
// RoundTrip has no pinned addresses.
func (t *Transport) authorizeResolved(ctx context.Context, s netpolicy.Session, d netpolicy.Destination) ([]net.IP, error) {
	addrs, err := t.resolve(ctx, d.Host)
	if err != nil {
		return nil, err
	}
	if dec := t.cfg.Authorizer.AuthorizeResolved(ctx, s, d, addrs); !dec.Allow {
		t.dropSession(s.ID)
		return nil, originError(dec)
	}
	return addrs, nil
}

// redialFor returns the dialer a pooled origin client uses for another
// connection to the same destination: same session, same pinned addresses.
func (t *Transport) redialFor(s netpolicy.Session, d netpolicy.Destination, addrs []net.IP) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		conn, err := t.dialPinned(ctx, addrs, d.Port)
		if err != nil {
			return nil, err
		}
		if d.Scheme == "http" {
			return conn, nil
		}
		c, _, err := t.handshake(ctx, s, d.Host, conn)
		if err != nil {
			conn.Close()
			return nil, err
		}
		return c, nil
	}
}

// upstream is one origin client identity. It owns the h2 or h1 transport and,
// when the CONNECT already handshook the origin, the connection to hand out
// first so the origin never sees a second handshake.
type upstream struct {
	seed   net.Conn
	dial   func(context.Context) (net.Conn, error)
	seedMu sync.Mutex
	h2     *http2.Transport
	h1     *http.Transport
}

func newUpstream(alpn string, seed net.Conn, dial func(context.Context) (net.Conn, error)) *upstream {
	u := &upstream{seed: seed, dial: dial}
	if alpn == "h2" {
		// http.Transport cannot select h2 over a uTLS conn on the pinned
		// toolchain (golang/go#78201), so h2 is explicit.
		u.h2 = &http2.Transport{
			DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
				return u.take(ctx)
			},
			DisableCompression: true, // keep the origin's content encoding
		}
		return u
	}
	u.h1 = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return u.take(ctx)
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return u.take(ctx)
		},
		ForceAttemptHTTP2:  false,
		DisableCompression: true, // keep the origin's content encoding
		IdleConnTimeout:    90 * time.Second,
	}
	return u
}

// take hands out the seeded connection once, then dials fresh ones.
func (u *upstream) take(ctx context.Context) (net.Conn, error) {
	u.seedMu.Lock()
	c := u.seed
	u.seed = nil
	u.seedMu.Unlock()
	if c != nil {
		return c, nil
	}
	return u.dial(ctx)
}

func (u *upstream) roundTrip(req *http.Request) (*http.Response, error) {
	if u.h2 != nil {
		return u.h2.RoundTrip(req)
	}
	return u.h1.RoundTrip(req)
}

func (u *upstream) closeIdle() {
	if u.h2 != nil {
		u.h2.CloseIdleConnections()
	}
	if u.h1 != nil {
		u.h1.CloseIdleConnections()
	}
}

// hopByHop are the RFC 7230 section 6.1 headers plus the proxy credentials. The
// gateway is the only proxy hop, so they are consumed here and never reach the
// origin.
var hopByHop = []string{
	"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// prepare clones the request for the origin: the mask is applied while Upgrade
// is still visible, then gateway credentials and hop-by-hop headers are
// removed. Everything else (duplicate headers, Accept, Cookie, Authorization,
// content encoding) is forwarded as the client sent it.
func prepare(req *http.Request, level MaskLevel) *http.Request {
	out := req.Clone(req.Context())
	out.RequestURI = ""
	applyMask(level, out)
	cleanHeaderInPlace(out.Header)
	return out
}

func cleanHeaderInPlace(out http.Header) {
	// Connection names further headers that apply to this hop only.
	for _, v := range out.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				out.Del(name)
			}
		}
	}
	for _, name := range hopByHop {
		out.Del(name)
	}
}
