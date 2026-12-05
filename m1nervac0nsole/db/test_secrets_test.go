package db

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// openSecretsScratchDB creates a throwaway database. These tests call
// InitSecrets, which encrypts every plaintext credential row under a key file
// that disappears with the temp dir — running that against the shared test
// database would make its credentials unrecoverable.
func openSecretsScratchDB(t *testing.T) (*DB, string) {
	t.Helper()
	u, err := url.Parse(testDSN(t))
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	name := fmt.Sprintf("m1nervac0nsole_secrets_%d_%d", os.Getpid(), time.Now().UnixNano())
	u.Path = "/" + name
	dsn := u.String()
	d, err := Open(dsn) // ensureDatabase creates the scratch database
	if err != nil {
		t.Fatalf("open scratch database: %v", err)
	}
	t.Cleanup(func() {
		d.Close()
		admin := *u
		admin.Path = "/postgres"
		conn, err := sql.Open("pgx", admin.String())
		if err != nil {
			return
		}
		_, _ = conn.Exec(`DROP DATABASE IF EXISTS ` + pgx.Identifier{name}.Sanitize() + ` WITH (FORCE)`)
		conn.Close()
	})
	t.Setenv(secretKeyFileEnv, "") // a CI key file must not override the temp key dir
	return d, dsn
}

func rawValue(t *testing.T, d *DB, query string, args ...any) string {
	t.Helper()
	var v string
	if err := d.QueryRow(query, args...).Scan(&v); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return v
}

func assertSealed(t *testing.T, what, raw string) {
	t.Helper()
	if !strings.Contains(raw, secretPrefix) {
		t.Fatalf("%s stored in clear: %q", what, raw)
	}
}

func TestSecretsRoundTripAllCredentialKinds(t *testing.T) {
	d, _ := openSecretsScratchDB(t)
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("InitSecrets: %v", err)
	}
	ctx := context.Background()

	// LLM profile api_key and proxy.
	pid, err := d.SaveProfile(&LLMProfile{Name: "secrets-profile", Format: "openai", Model: "m",
		APIKey: "sk-live-123", Proxy: "http://user:pass@proxy.example:3128"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.ProfileByID(pid)
	if err != nil {
		t.Fatal(err)
	}
	if got.APIKey != "sk-live-123" || got.Proxy != "http://user:pass@proxy.example:3128" {
		t.Fatalf("profile round trip = key %q proxy %q", got.APIKey, got.Proxy)
	}
	assertSealed(t, "llm_profiles.api_key", rawValue(t, d, `SELECT api_key FROM llm_profiles WHERE id=$1`, pid))
	assertSealed(t, "llm_profiles.proxy", rawValue(t, d, `SELECT proxy FROM llm_profiles WHERE id=$1`, pid))
	profiles, err := d.ListProfiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range profiles {
		if p.ID == pid && p.Proxy != "http://user:pass@proxy.example:3128" {
			t.Fatalf("ListProfiles proxy = %q", p.Proxy)
		}
	}

	// Task credential password.
	task, err := d.CreateTask("secrets task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := d.UpsertTaskCredential(task.ID, TaskCredentialInput{Domain: "example.test", Username: "u", Password: "p@ss word", Source: "user"})
	if err != nil {
		t.Fatal(err)
	}
	if cred.Password != "p@ss word" {
		t.Fatalf("credential round trip = %q", cred.Password)
	}
	creds, err := d.TaskCredentials(task.ID)
	if err != nil || len(creds) != 1 || creds[0].Password != "p@ss word" {
		t.Fatalf("TaskCredentials = %+v, %v", creds, err)
	}
	assertSealed(t, "task_credentials.password", rawValue(t, d, `SELECT password FROM task_credentials WHERE id=$1`, cred.ID))

	// MCP server env.
	mid, err := d.SaveMCP(&MCPServer{Name: "secrets-mcp", Transport: "stdio", Command: "x",
		Args: json.RawMessage(`[]`), Env: json.RawMessage(`{"GITHUB_TOKEN":"ghp_x"}`), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	servers, err := d.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	var envSeen bool
	for _, m := range servers {
		if m.ID == mid {
			envSeen = string(m.Env) == `{"GITHUB_TOKEN":"ghp_x"}`
		}
	}
	if !envSeen {
		t.Fatalf("MCP env round trip failed: %+v", servers)
	}
	assertSealed(t, "mcp_servers.env", rawValue(t, d, `SELECT env::text FROM mcp_servers WHERE id=$1`, mid))

	// Notification channel config.
	cfg := `{"bot_token":"123:abc","chat_id":"1"}`
	cid, err := d.SaveNotificationChannel(ctx, &NotificationChannel{Name: "secrets-channel", Kind: "telegram",
		Config: json.RawMessage(cfg), RatePerMin: 1})
	if err != nil {
		t.Fatal(err)
	}
	ch, err := d.NotificationChannelByID(ctx, cid)
	if err != nil || string(ch.Config) != cfg {
		t.Fatalf("channel config round trip = %s, %v", ch.Config, err)
	}
	assertSealed(t, "notification_channels.config", rawValue(t, d, `SELECT config::text FROM notification_channels WHERE id=$1`, cid))

	// Custom tool execution spec (HTTP headers carry tokens).
	exec := `{"method":"GET","url":"http://x/{q}","headers":{"Authorization":"Bearer tool-secret"}}`
	if err := d.CreateCustomTool(&Tool{Key: "secrets_custom_tool", Description: "d", Kind: "http",
		Exec: json.RawMessage(exec), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	tool, err := d.GetTool("secrets_custom_tool")
	if err != nil || !strings.Contains(string(tool.Exec), `"Bearer tool-secret"`) {
		t.Fatalf("tool exec round trip = %s, %v", tool.Exec, err)
	}
	assertSealed(t, "tools.exec", rawValue(t, d, `SELECT exec::text FROM tools WHERE key='secrets_custom_tool'`))

	// Web-search keys and proxies.
	for key, val := range map[string]string{
		"brave_search_api_key":  "brave-secret",
		"tavily_search_api_key": "tavily-secret",
		"web_search_proxy":      "http://u:p@search-proxy:8080",
		"global_proxy":          "http://u:p@egress-proxy:8080",
	} {
		if err := d.SetSetting(key, val); err != nil {
			t.Fatal(err)
		}
		back, ok, err := d.GetSetting(key)
		if err != nil || !ok || back != val {
			t.Fatalf("setting %s = %q ok=%v err=%v", key, back, ok, err)
		}
		assertSealed(t, "settings."+key, rawValue(t, d, `SELECT value FROM settings WHERE key=$1`, key))
	}
}

func TestSecretsLegacyPlaintextBackfilled(t *testing.T) {
	d, _ := openSecretsScratchDB(t)
	keyDir := t.TempDir()
	if err := d.InitSecrets(keyDir); err != nil {
		t.Fatalf("InitSecrets: %v", err)
	}
	// A row written before encryption existed.
	var pid int64
	if err := d.QueryRow(`INSERT INTO llm_profiles(name,format,model,api_key) VALUES('secrets-legacy','openai','m','legacy-key') RETURNING id`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	got, err := d.ProfileByID(pid)
	if err != nil {
		t.Fatal(err)
	}
	if got.APIKey != "legacy-key" {
		t.Fatalf("legacy plaintext not readable: %q", got.APIKey)
	}
	if err := d.InitSecrets(keyDir); err != nil { // idempotent: backfills the row above
		t.Fatalf("second InitSecrets: %v", err)
	}
	assertSealed(t, "backfilled llm_profiles.api_key", rawValue(t, d, `SELECT api_key FROM llm_profiles WHERE id=$1`, pid))
	got, err = d.ProfileByID(pid)
	if err != nil || got.APIKey != "legacy-key" {
		t.Fatalf("backfilled read = %q, %v", got.APIKey, err)
	}
}

func TestSecretsRefuseWrongOrMissingKey(t *testing.T) {
	d, _ := openSecretsScratchDB(t)
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("InitSecrets: %v", err)
	}
	if _, err := d.SaveProfile(&LLMProfile{Name: "secrets-key", Format: "openai", Model: "m", APIKey: "k"}); err != nil {
		t.Fatal(err)
	}

	wrongDir := t.TempDir()
	wrong := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := os.WriteFile(wrongDir+"/"+secretKeyFile, []byte(wrong+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := d.InitSecrets(wrongDir); err == nil || !strings.Contains(err.Error(), wrongDir) {
		t.Fatalf("wrong key error = %v, want one naming %s", err, wrongDir)
	}

	missingDir := t.TempDir()
	if err := d.InitSecrets(missingDir); err == nil || !strings.Contains(err.Error(), missingDir) {
		t.Fatalf("missing key error = %v, want one naming %s", err, missingDir)
	}
}

func TestSecretsNeverReturnCiphertextWithoutKey(t *testing.T) {
	d, dsn := openSecretsScratchDB(t)
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatalf("InitSecrets: %v", err)
	}
	pid, err := d.SaveProfile(&LLMProfile{Name: "secrets-nokey", Format: "openai", Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := Open(dsn) // same database, no InitSecrets
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.ProfileByID(pid); err == nil {
		t.Fatal("reading sealed credentials without the key must fail, not return ciphertext")
	}
}

func TestSecretNonceUniqueAndAuthenticated(t *testing.T) {
	box, err := newSecretBox(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	a, err := box.encrypt("llm_profiles.api_key", "same-value")
	if err != nil {
		t.Fatal(err)
	}
	b, err := box.encrypt("llm_profiles.api_key", "same-value")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two encryptions reused a nonce/ciphertext")
	}
	for _, v := range []string{a, b} {
		if plain, err := box.decrypt("llm_profiles.api_key", v); err != nil || plain != "same-value" {
			t.Fatalf("decrypt = %q, %v", plain, err)
		}
	}
	if _, err := box.decrypt("llm_profiles.proxy", a); err == nil {
		t.Fatal("a value sealed under another AAD must not open")
	}
	altered := a[:len(a)-2] + "AA"
	if _, err := box.decrypt("llm_profiles.api_key", altered); err == nil {
		t.Fatal("altered ciphertext must not open")
	}
}
