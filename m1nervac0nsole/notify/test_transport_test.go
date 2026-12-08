package notify

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Delivery is direct by design: the backend's HTTP(S)_PROXY must not apply.
func TestNotifyTransportIgnoresProxyEnv(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	probeReq, err := http.NewRequest(http.MethodPost, "http://notify-probe.example/hook", nil)
	if err != nil {
		t.Fatal(err)
	}
	if envProxy, err := http.ProxyFromEnvironment(probeReq); err != nil || envProxy == nil {
		t.Fatalf("expected ProxyFromEnvironment to resolve env proxy, got %v, %v", envProxy, err)
	}

	if notifyTransport.Proxy != nil {
		t.Fatal("notifyTransport still has a Proxy func; delivery would follow the environment proxy")
	}
	if httpClient.Transport != notifyTransport {
		t.Fatal("httpClient is not wired to notifyTransport")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	// Clone notifyTransport (preserving its nil Proxy) and steer the non-loopback
	// dial directly to srv so http.ProxyFromEnvironment cannot skip due to 127.0.0.1.
	tr := notifyTransport.Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	client := &http.Client{Transport: tr}
	resp, err := client.Post("http://notify-probe.example/hook", "application/json", nil)
	if err != nil {
		t.Fatalf("expected direct dial ignoring HTTP_PROXY, got %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
}
