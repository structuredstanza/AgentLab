package server

import (
	"database/sql"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/structuredstanza/AgentLab/m1nervac0nsole/db"
)

// secretsManagerTestDB creates a throwaway database whose secrets are sealed
// under a key in a temp data dir. InitSecrets encrypts every plaintext credential
// row, so the shared test database must never be used.
func secretsManagerTestDB(t *testing.T) (dsn, dataDir string) {
	t.Helper()
	base, _, err := db.DSN()
	if err != nil {
		t.Skip("test postgres not configured")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse test DSN: %v", err)
	}
	name := fmt.Sprintf("m1nervac0nsole_mgrsecrets_%d_%d", os.Getpid(), time.Now().UnixNano())
	u.Path = "/" + name
	dsn = u.String()
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	dataDir = t.TempDir()
	if err := pg.InitSecrets(dataDir); err != nil {
		t.Fatalf("InitSecrets: %v", err)
	}
	for key, val := range map[string]string{
		"brave_search_api_key": "brave-at-rest",
		"web_search_proxy":     "http://u:p@search-proxy:8080",
		"global_proxy":         "http://u:p@egress-proxy:8080",
	} {
		if err := pg.SetSetting(key, val); err != nil {
			t.Fatalf("seed %s: %v", key, err)
		}
	}
	pg.Close()
	t.Cleanup(func() {
		admin := *u
		admin.Path = "/postgres"
		conn, err := sql.Open("pgx", admin.String())
		if err != nil {
			return
		}
		_, _ = conn.Exec(`DROP DATABASE IF EXISTS ` + pgx.Identifier{name}.Sanitize() + ` WITH (FORCE)`)
		conn.Close()
	})
	return dsn, dataDir
}

// TestManagerReadsEncryptedSettingsAtStartup pins the startup order: the key must
// be loaded before NewManager caches the web-search keys, or every encrypted
// setting reads as empty until an operator saves it again.
func TestManagerReadsEncryptedSettingsAtStartup(t *testing.T) {
	dsn, dataDir := secretsManagerTestDB(t)
	t.Setenv("M1NERVAC0NSOLE_PG_DSN", dsn)
	t.Setenv("M1NERVAC0NSOLE_SECRET_KEY_FILE", "")

	m, err := NewManager(dataDir, "", WithSecrets())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	_, _, brave, tavily, proxy := m.WebSearch()
	if brave != "brave-at-rest" || tavily != "" || proxy != "http://u:p@search-proxy:8080" {
		t.Errorf("web search = brave %q tavily %q proxy %q", brave, tavily, proxy)
	}
	if got := m.GlobalProxy(); got != "http://u:p@egress-proxy:8080" {
		t.Errorf("global proxy = %q", got)
	}
	m.Close()

	// A wrong key must refuse startup, never run with credentials it cannot read.
	wrong := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	if err := os.WriteFile(filepath.Join(dataDir, "secret.key"), []byte(wrong+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewManager(dataDir, "", WithSecrets()); err == nil || !strings.Contains(err.Error(), dataDir) {
		t.Fatalf("wrong key startup error = %v, want one naming %s", err, dataDir)
	}
}
