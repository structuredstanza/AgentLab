package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodeRPCRejectsOversizedBody(t *testing.T) {
	body := `{"jsonrpc":"2.0","id":1,"result":{"big":"` + strings.Repeat("a", mcpMaxRPCBytes) + `"}}`
	if _, err := decodeRPC(strings.NewReader(body)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized JSON-RPC body was accepted: %v", err)
	}
}

func TestParseSSERejectsOversizedPayload(t *testing.T) {
	// Separate lines so the per-line scanner cap is not what trips: the
	// assembled data of one event is what must be bounded.
	var b strings.Builder
	chunk := strings.Repeat("a", 1<<20)
	for range 9 {
		b.WriteString("data: " + chunk + "\n")
	}
	b.WriteString("\n")
	if _, err := parseSSE(strings.NewReader(b.String()), 1); err == nil || !strings.Contains(err.Error(), "sse payload exceeds") {
		t.Fatalf("oversized SSE payload was accepted: %v", err)
	}
}

// The client offers the newest protocol version first and adopts the version
// the server negotiates back.
func TestProtocolNegotiationOffersNewestThenFallsBack(t *testing.T) {
	var offered []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			params, _ := req.Params.(map[string]any)
			version, _ := params["protocolVersion"].(string)
			offered = append(offered, version)
			if version != "2025-06-18" {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32602,"message":"Unsupported protocol version"}}`, req.ID)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"t","version":"0"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := New(context.Background(), "t", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	if len(offered) != 2 || offered[0] != "2025-11-25" || offered[1] != "2025-06-18" {
		t.Fatalf("offered versions = %v, want [2025-11-25 2025-06-18]", offered)
	}
	if c.protocol != "2025-06-18" {
		t.Fatalf("negotiated protocol = %q", c.protocol)
	}
}
