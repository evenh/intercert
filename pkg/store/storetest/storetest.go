// Package storetest gives tests in other packages a migrated Postgres database.
package storetest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/evenh/intercert/pkg/store"
)

// OpenDB returns a database in a new schema with all migrations. The schema is removed at the
// end of the test. If INTERCERT_TEST_DATABASE_URL is empty, the test is skipped.
func OpenDB(t *testing.T) *sql.DB {
	t.Helper()
	db, _ := OpenDBURL(t)
	return db
}

// OpenDBURL does the same as OpenDB. It also returns the URL of the database with the schema, for
// a test that starts a server that opens the database itself.
func OpenDBURL(t *testing.T) (*sql.DB, string) {
	t.Helper()
	raw := os.Getenv("INTERCERT_TEST_DATABASE_URL")
	if raw == "" {
		t.Skip("INTERCERT_TEST_DATABASE_URL is not set")
	}
	schema := "test_" + strings.ToLower(rand.Text()) // search_path is not quoted, so use lowercase
	quoted := pgx.Identifier{schema}.Sanitize()
	exec := func(ctx context.Context, sql string) {
		conn, err := pgx.Connect(ctx, raw)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(context.Background()) }()
		if _, err = conn.Exec(ctx, sql); err != nil {
			t.Error(err)
		}
	}
	exec(t.Context(), "CREATE SCHEMA "+quoted)
	t.Cleanup(func() { exec(context.Background(), "DROP SCHEMA "+quoted+" CASCADE") })

	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema) // pgx sends unknown URL parameters as run-time parameters.
	// A test can find its own connections in pg_stat_activity by the application name.
	q.Set("application_name", schema)
	u.RawQuery = q.Encode()
	db, err := store.Open(t.Context(), u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, u.String()
}
