package db

import (
	"database/sql"
	"net/url"
	"testing"

	"github.com/jackc/pgx/v5"
)

// The database name comes from the DSN, not from a literal: it must be quoted
// as an identifier, so a name containing a quote creates that database instead
// of a syntax error (or worse).
func TestEnsureDatabaseQuotesTheName(t *testing.T) {
	dsn := testDSN(t)
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		t.Skipf("DSN is not a postgres URL (%v)", err)
	}
	const name = `w1b"quote`
	created := *u
	created.Path = "/" + name
	admin := *u
	admin.Path = "/postgres"

	adminDB, err := sql.Open("pgx", admin.String())
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer adminDB.Close()
	if err := adminDB.Ping(); err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	drop := func() {
		_, _ = adminDB.Exec(`DROP DATABASE IF EXISTS ` + pgx.Identifier{name}.Sanitize())
	}
	drop()
	t.Cleanup(drop)

	if err := ensureDatabase(created.String()); err != nil {
		t.Fatalf("ensureDatabase with a quoted name: %v", err)
	}
	var exists bool
	if err := adminDB.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, name).Scan(&exists); err != nil || !exists {
		t.Fatalf("database %q was not created (exists=%v err=%v)", name, exists, err)
	}
}
