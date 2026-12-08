package traffic

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/useragent"
)

// Replay sends a recorded request back through the recorder (which forwards it
// through the gateway under the caller's netpolicy session). Replay never dials
// directly: an empty proxy URL or one without a session is refused.

const (
	maxReplayBody     = 8 * 1024 * 1024
	maxReplayResponse = 2 * 1024 * 1024
	maxReplayHeaders  = 200
)

var (
	// ErrReplayInvalid marks a replay rejected before anything is sent.
	ErrReplayInvalid = errors.New("invalid replay request")
	// ErrReplayTooLarge marks a body over the replay cap.
	ErrReplayTooLarge = errors.New("replay body too large")
	// ErrReplayNoSession marks a replay without a gateway session: replay is
	// never allowed to dial directly.
	ErrReplayNoSession = errors.New("replay requires a gateway session")
	// ErrReplayPreview marks a request whose body was stored as a preview only.
	ErrReplayPreview = errors.New("only a preview of the recorded request body is stored; replay is disabled for this exchange")
)

// ReplayHeader is one header line, kept as a list so duplicates and order survive.
type ReplayHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ReplayResult is the response as received by the client side of the proxy.
type ReplayResult struct {
	Status     int            `json:"status"`
	Headers    []ReplayHeader `json:"headers"`
	Raw        string         `json:"raw"`
	DurationMS int64          `json:"duration_ms"`
	Truncated  bool           `json:"truncated"`
}

// replayDropped headers are recomputed by net/http or hop-by-hop.
var replayDropped = map[string]bool{
	"Connection": true, "Proxy-Connection": true, "Keep-Alive": true,
	"Proxy-Authenticate": true, "Proxy-Authorization": true, "Te": true,
	"Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
	"Content-Length": true, "Host": true, "Expect": true,
}

// ExchangeURL returns the full URL a recorded exchange was sent to.
func (t *Traffic) ExchangeURL(id string) (string, error) {
	var raw string
	if err := t.db.QueryRow(`SELECT url FROM exchanges WHERE id=?`, id).Scan(&raw); err != nil {
		return "", err
	}
	return raw, nil
}

// ReplayRecorded replays one stored exchange through proxyURL (the recorder
// address with the session credential as its user part). The request body must
// be stored in full: a preview-only capture is refused rather than sent.
func (t *Traffic) ReplayRecorded(ctx context.Context, id, proxyURL string) (ReplayResult, error) {
	if strings.TrimSpace(proxyURL) == "" {
		return ReplayResult{}, ErrReplayNoSession
	}
	var rawURL, legacyPath string
	var reqLen int
	err := t.db.QueryRow(`SELECT e.url,COALESCE(e.path,''),e.req_len FROM exchanges e WHERE e.id=?`, id).Scan(&rawURL, &legacyPath, &reqLen)
	if err != nil {
		return ReplayResult{}, err
	}
	reqHead, reqBody, _, _, err := t.loadFullExchange(id, legacyPath)
	if err != nil {
		return ReplayResult{}, err
	}
	if len(reqBody) < reqLen {
		return ReplayResult{}, ErrReplayPreview
	}
	if len(reqBody) > maxReplayBody {
		return ReplayResult{}, fmt.Errorf("%w: body is %d bytes, over the %d-byte limit", ErrReplayTooLarge, len(reqBody), maxReplayBody)
	}

	target, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" {
		return ReplayResult{}, fmt.Errorf("%w: stored URL %q is not an absolute http(s) URL", ErrReplayInvalid, redactURLUserinfo(rawURL))
	}
	if target.User != nil {
		return ReplayResult{}, fmt.Errorf("%w: stored URL carries user info", ErrReplayInvalid)
	}
	storedMethod, _, storedHeaders := parseStoredRequest(reqHead)
	method := strings.ToUpper(strings.TrimSpace(storedMethod))
	if method == "" || strings.EqualFold(method, http.MethodConnect) || !httpToken.MatchString(method) {
		return ReplayResult{}, fmt.Errorf("%w: method %q cannot be replayed", ErrReplayInvalid, storedMethod)
	}
	header, err := replayHeaders(target, storedHeaders)
	if err != nil {
		return ReplayResult{}, err
	}

	client, closeTransport, err := t.replayClient(proxyURL)
	if err != nil {
		return ReplayResult{}, err
	}
	defer closeTransport()
	var body io.Reader
	if len(reqBody) > 0 {
		body = bytes.NewReader(reqBody)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return ReplayResult{}, fmt.Errorf("%w: %v", ErrReplayInvalid, err)
	}
	httpReq.Header = header

	start := time.Now()
	resp, err := client.Do(httpReq)
	if err != nil {
		return ReplayResult{}, fmt.Errorf("replay %s %s: %w", method, target.Redacted(), err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxReplayResponse+1))
	if err != nil {
		return ReplayResult{}, fmt.Errorf("replay %s %s: reading response: %w", method, target.Redacted(), err)
	}
	res := ReplayResult{Status: resp.StatusCode, DurationMS: time.Since(start).Milliseconds()}
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			res.Headers = append(res.Headers, ReplayHeader{Name: k, Value: v})
		}
	}
	if len(data) > maxReplayResponse {
		data = data[:maxReplayResponse]
		res.Truncated = true
	}
	res.Raw = fmt.Sprintf("%s %s\n%s\n%s", resp.Proto, resp.Status, headerTextFromMap(resp.Header), data)
	return res, nil
}

// replayHeaders rebuilds the outgoing header set from the stored request head,
// refusing what would change the destination or meaning of the replay.
func replayHeaders(target *url.URL, stored []HARHeader) (http.Header, error) {
	if len(stored) > maxReplayHeaders {
		return nil, fmt.Errorf("%w: %d headers, over the limit of %d", ErrReplayInvalid, len(stored), maxReplayHeaders)
	}
	connectionNamed := map[string]bool{}
	for _, h := range stored {
		if !strings.EqualFold(h.Name, "Connection") {
			continue
		}
		for token := range strings.SplitSeq(h.Value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				connectionNamed[http.CanonicalHeaderKey(token)] = true
			}
		}
	}
	header := http.Header{}
	for _, h := range stored {
		name := strings.TrimSpace(h.Name)
		if !httpToken.MatchString(name) {
			return nil, fmt.Errorf("%w: invalid header name %q", ErrReplayInvalid, h.Name)
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return nil, fmt.Errorf("%w: header %s contains a line break", ErrReplayInvalid, name)
		}
		canonical := http.CanonicalHeaderKey(name)
		switch {
		case canonical == "Upgrade":
			return nil, fmt.Errorf("%w: Upgrade requests cannot be replayed", ErrReplayInvalid)
		case canonical == "Host":
			if !strings.EqualFold(strings.TrimSpace(h.Value), target.Host) {
				return nil, fmt.Errorf("%w: Host %q differs from the URL host %q", ErrReplayInvalid, h.Value, target.Host)
			}
		case replayDropped[canonical], connectionNamed[canonical]:
		default:
			header.Add(canonical, h.Value)
		}
	}
	// A stored request without a User-Agent goes out with the shared outbound
	// identity instead of net/http's Go-http-client default.
	useragent.SetIfAbsent(header.Set, header.Get("User-Agent"))
	// Stored request heads keep Host separately; restore it for the proxy.
	header.Set("Host", target.Host)
	return header, nil
}

func headerTextFromMap(h http.Header) string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// replayClient builds a one-shot client through the given proxy, trusting the
// cached recorder CA + system roots (a passthrough host still verifies).
func (t *Traffic) replayClient(proxyURL string) (*http.Client, func(), error) {
	pu, err := url.Parse(proxyURL)
	if err != nil || pu.Host == "" {
		return nil, nil, fmt.Errorf("%w: proxy URL is not usable", ErrReplayNoSession)
	}
	roots, err := t.replayCertPool()
	if err != nil {
		return nil, nil, err
	}
	transport := &http.Transport{
		Proxy:              http.ProxyURL(pu),
		TLSClientConfig:    &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		DisableCompression: true,
		DisableKeepAlives:  true,
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, transport.CloseIdleConnections, nil
}

func (t *Traffic) replayCertPool() (*x509.CertPool, error) {
	caPath := t.CACertPath()
	fi, err := os.Stat(caPath)
	if err != nil {
		return nil, fmt.Errorf("replay proxy CA: %w", err)
	}
	modNS, size := fi.ModTime().UnixNano(), fi.Size()

	t.replayCAMu.Lock()
	defer t.replayCAMu.Unlock()
	if pool, ok := t.replayCAPool.(*x509.CertPool); ok && pool != nil && t.replayCAModNS == modNS && t.replayCASize == size {
		return pool, nil
	}
	pem, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("replay proxy CA: %w", err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("replay proxy CA: no certificate in %s", caPath)
	}
	t.replayCAPool = roots
	t.replayCAModNS = modNS
	t.replayCASize = size
	return roots, nil
}
