package agent

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/structuredstanza/norma/llm"
)

// The provider name is operator-typed; " Ollama " must select Ollama instead of
// silently falling back to the Anthropic default.
func TestFromEnvNormalisesProviderAndEndpoint(t *testing.T) {
	t.Setenv("M1NERVAC0NSOLE_LLM_PROVIDER", " Ollama ")
	t.Setenv("M1NERVAC0NSOLE_LLM_BASE_URL", "")
	t.Setenv("M1NERVAC0NSOLE_LLM_MODEL", "")
	t.Setenv("OLLAMA_HOST", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")

	c, ok := FromEnv()
	if !ok {
		t.Fatal("ollama env config must be usable without a key")
	}
	if c.Format != FormatOllama {
		t.Fatalf("format=%v, want %v (provider %q not normalised)", c.Format, FormatOllama, " Ollama ")
	}

	// The endpoint and model are trimmed too, not only for Ollama (whose base
	// URL normaliser happens to trim as a side effect).
	t.Setenv("M1NERVAC0NSOLE_LLM_PROVIDER", " anthropic ")
	t.Setenv("ANTHROPIC_API_KEY", "sk-test")
	t.Setenv("M1NERVAC0NSOLE_LLM_BASE_URL", "  https://example.test  ")
	t.Setenv("M1NERVAC0NSOLE_LLM_MODEL", " claude-x ")
	c, ok = FromEnv()
	if !ok {
		t.Fatal("anthropic env config with a key must be usable")
	}
	if c.BaseURL != "https://example.test" {
		t.Fatalf("base URL=%q, want the trimmed endpoint", c.BaseURL)
	}
	if c.Model != "claude-x" {
		t.Fatalf("model=%q, want the trimmed model", c.Model)
	}
}

// Model requests carry credentials. A redirect to another origin must be
// returned to the caller, not followed: following it would replay the API key
// header at the second host.
func TestModelClientRefusesCrossOriginRedirect(t *testing.T) {
	var hits int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = io.WriteString(w, "leaked")
	}))
	defer other.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()

	client, err := quotaAwareHTTPClient("", "", "", llm.FormatOpenAI)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, origin.URL, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-api-key", "sk-secret")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("cross-origin redirect must be returned, not an error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("status=%d, want the 307 handed back", resp.StatusCode)
	}
	if hits != 0 {
		t.Fatalf("the redirect target received %d request(s) carrying the credential headers", hits)
	}
}

// Same-origin redirects still work: a gateway may move /v1/models to a new
// path on the same host.
func TestModelClientFollowsSameOriginRedirect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			_, _ = io.WriteString(w, "ok")
			return
		}
		http.Redirect(w, r, "/moved", http.StatusFound)
	}))
	defer srv.Close()

	client, err := quotaAwareHTTPClient("", "", "", llm.FormatOpenAI)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(srv.URL + "/start")
	if err != nil {
		t.Fatalf("same-origin redirect: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("status=%d body=%q, want the followed redirect", resp.StatusCode, body)
	}
}
