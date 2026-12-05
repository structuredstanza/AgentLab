package agent

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/structuredstanza/norma/llm"
)

// A profile's User-Agent must reach the provider on the wire; an empty one
// leaves the shared client identity in place instead of blanking the header.
func TestProfileUserAgentSentOnModelRequests(t *testing.T) {
	cases := []struct {
		name string
		ua   string
		want string // "" = do not assert an exact value, only that it is not the configured one
	}{
		{name: "custom identity", ua: "probe-agent/1.0", want: "probe-agent/1.0"},
		{name: "shared identity", ua: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = r.Header.Get("User-Agent")
				_, _ = io.ReadAll(r.Body)
				w.Header().Set("content-type", "text/event-stream")
				_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n")
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
			}))
			defer srv.Close()

			prov, err := Config{
				Format:    llm.FormatOpenAI,
				BaseURL:   srv.URL,
				APIKey:    "test-key",
				Model:     "gpt-test",
				UserAgent: tc.ua,
			}.NewProvider()
			if err != nil {
				t.Fatalf("NewProvider: %v", err)
			}
			for _, err := range prov.Stream(context.Background(), llm.CompletionRequest{
				Messages: []llm.Message{{Role: "user", Content: []llm.ContentBlock{{Type: "text", Text: "go"}}}},
			}) {
				if err != nil {
					t.Fatalf("stream: %v", err)
				}
			}
			if tc.want != "" && seen != tc.want {
				t.Fatalf("provider saw User-Agent %q, want %q", seen, tc.want)
			}
			if tc.want == "" && (seen == "" || strings.EqualFold(seen, "probe-agent/1.0")) {
				t.Fatalf("empty profile User-Agent must keep the shared identity, saw %q", seen)
			}
		})
	}
}
