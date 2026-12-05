package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// TestProfileUserAgentPersistedValidatedAndListed covers the per-profile
// User-Agent end to end at the API boundary: a saved value is trimmed and comes
// back on the profile list, and illegal values (control characters, over 256
// bytes) are refused with 400 before anything is stored.
func TestProfileUserAgentPersistedValidatedAndListed(t *testing.T) {
	m, s, token := memoryTestServer(t)
	name := "probe-ua-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	id, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: name, Format: "openai", AuthMethod: "api_key", Model: "gpt-x", APIKey: "k",
		UserAgent: "  probe-agent/1.0  ",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	stored, err := m.pg.ProfileByID(id)
	if err != nil || stored == nil {
		t.Fatalf("profile %d: %v", id, err)
	}
	if stored.UserAgent != "probe-agent/1.0" {
		t.Fatalf("stored UserAgent=%q, want the trimmed value", stored.UserAgent)
	}

	code, out := memoryAPI(t, s, token, http.MethodGet, "/api/llm/profiles", "")
	if code != http.StatusOK {
		t.Fatalf("list status=%d %v", code, out)
	}
	profiles, _ := out["profiles"].([]any)
	found := ""
	for _, raw := range profiles {
		p, _ := raw.(map[string]any)
		if p["id"] == fmt.Sprint(id) {
			found, _ = p["user_agent"].(string)
		}
	}
	if found != "probe-agent/1.0" {
		t.Fatalf("listed user_agent=%q, want probe-agent/1.0", found)
	}

	body := func(extra string) string {
		return fmt.Sprintf(`{"name":%q,"format":"openai","auth_method":"api_key","model":"gpt-x"%s}`, name+"-bad", extra)
	}
	for _, tc := range []struct{ name, body string }{
		{"control character", body(`,"user_agent":"agent/1.0\r\nX-Injected: 1"`)},
		{"over 256 bytes", body(`,"user_agent":"` + strings.Repeat("a", 257) + `"`)},
		{"native profile", `{"name":"` + name + `-native","format":"openai-responses","auth_method":"codex","model":"gpt-x","user_agent":"agent/1.0"}`},
	} {
		if code, out := memoryAPI(t, s, token, http.MethodPost, "/api/llm/profiles", tc.body); code != http.StatusBadRequest {
			t.Fatalf("%s: status=%d %v, want 400", tc.name, code, out)
		}
	}
	storedProfiles, err := m.pg.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range storedProfiles {
		if strings.HasPrefix(p.Name, name+"-bad") || strings.HasPrefix(p.Name, name+"-native") {
			t.Fatalf("a refused profile was stored: %s", p.Name)
		}
	}

	// 256 bytes exactly, with spaces, is legal and stored trimmed.
	edge := strings.Repeat("b", 256)
	code, out = memoryAPI(t, s, token, http.MethodPost, "/api/llm/profiles",
		fmt.Sprintf(`{"name":%q,"format":"openai","auth_method":"api_key","model":"gpt-x","user_agent":" %s "}`, name+"-edge", edge))
	if code != http.StatusOK {
		t.Fatalf("256-byte user_agent status=%d %v", code, out)
	}
	edgeID, _ := out["id"].(float64)
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, int64(edgeID)) })
	var got string
	if err := m.pg.QueryRow(`SELECT user_agent FROM llm_profiles WHERE id=$1`, int64(edgeID)).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != edge {
		t.Fatalf("edge user_agent length=%d, want the 256-byte value trimmed", len(got))
	}
}

// The profile DTO must carry the field even when unset, so the form never
// receives a null that it would render as "undefined".
func TestProfileUserAgentDTOEmpty(t *testing.T) {
	m, s, token := memoryTestServer(t)
	name := "probe-ua-empty-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	id, err := m.pg.SaveProfile(&db.LLMProfile{Name: name, Format: "openai", AuthMethod: "api_key", Model: "gpt-x", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })

	code, out := memoryAPI(t, s, token, http.MethodGet, "/api/llm/profiles", "")
	if code != http.StatusOK {
		t.Fatalf("list status=%d %v", code, out)
	}
	profiles, _ := out["profiles"].([]any)
	for _, raw := range profiles {
		p, _ := raw.(map[string]any)
		if p["id"] == fmt.Sprint(id) {
			ua, ok := p["user_agent"].(string)
			if !ok || ua != "" {
				t.Fatalf("empty profile user_agent=%v (present=%v), want \"\"", p["user_agent"], ok)
			}
			return
		}
	}
	t.Fatalf("profile %d missing from the list", id)
}
