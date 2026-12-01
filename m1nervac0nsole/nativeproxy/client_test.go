package nativeproxy

import (
	"net/http"
	"testing"
)

func TestClientTransportPoolBounds(t *testing.T) {
	c, err := New("http://127.0.0.1:8788", "test-token")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport = %T, want *http.Transport", c.http.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("Proxy must be nil so environment proxies cannot intercept loopback proxy calls")
	}
	if tr.MaxIdleConns != 32 {
		t.Fatalf("MaxIdleConns = %d, want 32", tr.MaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != 16 {
		t.Fatalf("MaxIdleConnsPerHost = %d, want 16", tr.MaxIdleConnsPerHost)
	}
}
