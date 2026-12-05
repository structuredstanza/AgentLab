package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/structuredstanza/AgentLab/m1nervac0nsole/config"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("M1NERVAC0NSOLE_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("M1NERVAC0NSOLE_PG_DSN", "")
	got, source, err := config.PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}
	if !strings.Contains(source, "database") {
		t.Errorf("fields source label should name the database fields: %q", source)
	}

	// env wins over config file
	t.Setenv("M1NERVAC0NSOLE_PG_DSN", "postgres://envwins/x")
	if got, source, err := config.PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	} else if !strings.Contains(source, "M1NERVAC0NSOLE_PG_DSN") {
		t.Errorf("env source label should name M1NERVAC0NSOLE_PG_DSN: %q", source)
	}

	// no env, no file → error (no built-in default), keeping actionable identifiers verbatim
	t.Setenv("M1NERVAC0NSOLE_PG_DSN", "")
	t.Setenv("M1NERVAC0NSOLE_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := config.PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	} else {
		for _, ident := range []string{"M1NERVAC0NSOLE_PG_DSN", "database", "dsn", "host/user/dbname"} {
			if !strings.Contains(err.Error(), ident) {
				t.Errorf("startup error should keep identifier %q verbatim: %q", ident, err.Error())
			}
		}
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("M1NERVAC0NSOLE_CONFIG", cfgPath)
	if got, source, err := config.PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	} else if !strings.Contains(source, "database.dsn") {
		t.Errorf("dsn source label should name database.dsn: %q", source)
	}
}

// A malformed config file must surface, naming the path, instead of silently
// running with defaults while the operator believes it is in effect.
func TestLoadReportsMalformedJSON(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"database":`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("M1NERVAC0NSOLE_CONFIG", cfgPath)
	t.Setenv("M1NERVAC0NSOLE_PG_DSN", "")

	if _, err := config.Load(); err == nil {
		t.Fatal("malformed JSON must be an error")
	} else if !strings.Contains(err.Error(), cfgPath) {
		t.Fatalf("error does not name the config path: %v", err)
	}
	if _, _, err := config.PostgresDSN(); err == nil || !strings.Contains(err.Error(), cfgPath) {
		t.Fatalf("PostgresDSN error=%v, want the config path named", err)
	}
}

// Redact is used for startup logging; no DSN shape may put a password there.
func TestRedactNeverReturnsAPassword(t *testing.T) {
	for _, dsn := range []string{
		"postgres://u:s3cret@db:5432/app?sslmode=disable",
		"host=db user=u password=s3cret dbname=app",
		"host=db password='two words' dbname=app",
		"postgres://u:s3cret@db:notaport/app",
	} {
		got := config.Redact(dsn)
		if strings.Contains(got, "s3cret") || strings.Contains(got, "two words") {
			t.Errorf("Redact(%q)=%q leaks the password", dsn, got)
		}
	}
}
