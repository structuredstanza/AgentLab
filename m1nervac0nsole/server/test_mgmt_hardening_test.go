package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/llmpool"
	"github.com/structuredstanza/norma/llm"
)

// With pool failover off the profile is served by a bare provider. Its attempts
// must still reach the shared breaker, keyed by that profile, or the LLM health
// panel never sees a broken profile.
func TestBareProviderAttemptsReachSharedHealth(t *testing.T) {
	reg := llmpool.NewRegistry(nil, nil)
	s := &Server{llmHealth: reg}
	failing := &failingProvider{err: fmt.Errorf("openai: status 402: insufficient_quota")}

	prov := s.recordHealth(7, failing)
	if _, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{}); err == nil {
		t.Fatal("the failing provider returned no error")
	}
	if st := reg.Get(7); !st.Open() {
		t.Fatalf("profile 7 health=%+v, want the failed call recorded", st)
	}

	// A Pool records its own members; wrapping it would double-count.
	pool := llmpool.New([]*llmpool.Member{{ID: 7, Prov: failing}}, reg)
	if got, ok := s.recordHealth(7, pool).(*llmpool.Pool); !ok || got != pool {
		t.Fatal("a failover pool must be returned unwrapped")
	}
	// The bound profile id 0 path (global provider) has nothing to key on.
	if got := s.recordHealth(0, failing); got != llm.Provider(failing) {
		t.Fatal("a provider without a profile id must be returned unwrapped")
	}
}

// The model-list request carries the profile's API key to whatever base_url it
// names, so a reserved destination is refused before any connection is made.
func TestListModelsRefusesReservedEndpoint(t *testing.T) {
	body, _ := json.Marshal(map[string]any{
		"provider": "openai",
		"base_url": "http://10.1.2.3/v1",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/llm/models", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	(&Server{}).pgListModels(rec, req)

	var out struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.OK {
		t.Fatalf("listing against a private endpoint succeeded: %s", rec.Body.String())
	}
	if !strings.Contains(out.Error, "refused") || !strings.Contains(out.Error, "10.1.2.3") {
		t.Fatalf("error=%q, want the reserved-endpoint refusal naming the host", out.Error)
	}
}

// Loopback is the one allowed reserved destination: it is the Ollama default
// and where a local proxy lives. Everything else reserved is refused.
func TestReservedEndpointAllowsExplicitLoopback(t *testing.T) {
	for _, ok := range []string{
		"http://127.0.0.1:11434/v1",
		"http://[::1]:8080",
		"http://localhost:8080/v1",
		"socks5://127.0.0.1:1080",
	} {
		if err := reservedLLMEndpoint(ok); err != nil {
			t.Errorf("%s must stay allowed: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://10.1.2.3/v1",
		"http://169.254.169.254/latest",
		"http://metadata.google.internal/v1",
		"http://[fe80::1]/v1",
	} {
		if err := reservedLLMEndpoint(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}

// Saving a profile must refuse base_url/proxy on a reserved destination too;
// otherwise every later model call ships the stored key there.
func TestSaveProfileRefusesReservedEndpoint(t *testing.T) {
	m, s, _ := memoryTestServer(t)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE name = 'probe-reserved'`) })

	body, _ := json.Marshal(map[string]any{
		"name":        "probe-reserved",
		"format":      "openai",
		"auth_method": "api_key",
		"base_url":    "http://10.1.2.3/v1",
		"model":       "gpt-x",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.pgSaveProfile(rec, req)
	if rec.Code != 400 {
		t.Fatalf("status=%d, want 400 for a reserved endpoint: %s", rec.Code, rec.Body.String())
	}
	profiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		if p.Name == "probe-reserved" {
			t.Fatal("the refused profile was stored anyway")
		}
	}
}

// Skill file operations run inside os.OpenRoot: a symlink that points out of
// the skill tree is refused instead of read, overwritten or deleted through.
func TestSkillFileOpsRefuseSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "skills")
	skill := filepath.Join(dir, "probe-skill")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{skill, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP-SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(skill, "leak.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(skill, "leak-dir")); err != nil {
		t.Fatal(err)
	}
	s := &Server{skillDir: dir}

	call := func(handler func(http.ResponseWriter, *http.Request), method, file string, body any) *httptest.ResponseRecorder {
		var reader *bytes.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			reader = bytes.NewReader(raw)
		} else {
			reader = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, "/", reader)
		req.SetPathValue("name", "probe-skill")
		if file != "" {
			req.SetPathValue("file", file)
		}
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}

	if rec := call(s.fsReadFile, http.MethodGet, "leak.txt", nil); rec.Code == 200 || strings.Contains(rec.Body.String(), "TOP-SECRET") {
		t.Fatalf("read through the escaping symlink returned status %d: %s", rec.Code, rec.Body.String())
	}
	if rec := call(s.fsListFiles, http.MethodGet, "", nil); strings.Contains(rec.Body.String(), "secret.txt") {
		t.Fatalf("listing descended through the escaping directory link: %s", rec.Body.String())
	}
	if rec := call(s.fsWriteFile, http.MethodPut, "leak.txt", map[string]string{"content": "owned"}); rec.Code == 200 {
		t.Fatalf("write through the escaping symlink was accepted: %s", rec.Body.String())
	}
	if got, err := os.ReadFile(secret); err != nil || string(got) != "TOP-SECRET" {
		t.Fatalf("the symlink target was modified: %q err=%v", got, err)
	}
	_ = call(s.fsDeletePath, http.MethodDelete, "leak.txt", nil)
	if _, err := os.Stat(secret); err != nil {
		t.Fatalf("delete removed the symlink target: %v", err)
	}
}
