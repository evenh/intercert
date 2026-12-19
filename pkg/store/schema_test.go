package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// TestSessionDefaults makes sure that each connection has the timeouts of sessionDefaults, and
// that the name of the application is set.
func TestSessionDefaults(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	for name, want := range map[string]string{
		"lock_timeout": "10s", "statement_timeout": "1min", "idle_in_transaction_session_timeout": "1min",
		"client_connection_check_interval": "10s",
	} {
		var got string
		if err := db.QueryRowContext(t.Context(), "SELECT current_setting($1)", name).Scan(&got); err != nil || got != want {
			t.Errorf("%s = %q, %v, want %q", name, got, err, want)
		}
	}
	var app string
	if err := db.QueryRowContext(t.Context(), "SHOW application_name").Scan(&app); err != nil || app != "intercert" {
		t.Errorf("application_name = %q, %v, want intercert", app, err)
	}
}

// TestMigrationWithoutTransaction makes sure that a file with the no-transaction marker can run a
// statement that needs to be outside a transaction, and records its version.
func TestMigrationWithoutTransaction(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	script := noTransaction + "\nCREATE INDEX CONCURRENTLY IF NOT EXISTS settings_updated ON settings (updated)"
	if err = applyMigration(ctx, conn, "migrations/999_test.sql", 999, script); err != nil {
		t.Fatal(err)
	}
	var indexes, versions int
	if err = db.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'settings_updated'),
			(SELECT count(*) FROM schema_version WHERE migration_version = 999)`).Scan(&indexes, &versions); err != nil || indexes != 1 || versions != 1 {
		t.Fatalf("index %d, version %d, %v, want 1 and 1", indexes, versions, err)
	}
}

// TestDNSNamesAreLowercase makes sure that the database refuses a DNS name with a capital letter.
func TestDNSNamesAreLowercase(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	if _, err := db.ExecContext(t.Context(), "INSERT INTO renew_claims (dns_name, claimed) VALUES ('Example.com', now())"); err == nil {
		t.Fatal("the database accepted a DNS name with a capital letter")
	}
}

// TestNoKeywordColumns makes sure that no column of the schema is a PostgreSQL keyword.
func TestNoKeywordColumns(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	columns, err := queryAll(t.Context(), db, scanString, `
		SELECT table_name || '.' || column_name FROM information_schema.columns
		WHERE table_schema = current_schema() AND column_name IN (SELECT word FROM pg_get_keywords())`)
	if err != nil {
		t.Fatal(err)
	}
	if len(columns) > 0 {
		t.Errorf("columns with a keyword as name: %v", columns)
	}
}

// TestMigrationTriesAgainAfterLockTimeout makes sure that a migration that cannot get its lock
// waits and tries again, so that a long query does not make the start of a replica fail.
func TestMigrationTriesAgainAfterLockTimeout(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	blocker, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback() }()
	if _, err = blocker.ExecContext(ctx, "LOCK TABLE settings IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	// The first try times out after 3 seconds. The lock is free before the second try.
	time.AfterFunc(4*time.Second, func() { _ = blocker.Rollback() })

	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err = applyMigration(ctx, conn, "migrations/999_test.sql", 999, "ALTER TABLE settings ADD COLUMN extra integer"); err != nil {
		t.Fatalf("applyMigration = %v, want success after a second try", err)
	}
	var columns int
	if err = db.QueryRowContext(ctx, `
		SELECT count(*) FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'settings' AND column_name = 'extra'`).Scan(&columns); err != nil || columns != 1 {
		t.Fatalf("the migration left %d columns, %v, want 1", columns, err)
	}
}

// TestPruneHasOneWorker makes sure that Prune does nothing if another replica prunes now.
func TestPruneHasOneWorker(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, "INSERT INTO renew_claims (dns_name, claimed) VALUES ('old', now() - interval '100 days')"); err != nil {
		t.Fatal(err)
	}
	other, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Rollback() }()
	holdPruneLock(ctx, t, other)
	if n, pruneErr := Prune(ctx, db, 90*24*time.Hour); pruneErr != nil || n != 0 {
		t.Fatalf("Prune while another replica prunes = %d, %v, want 0", n, pruneErr)
	}
	_ = other.Rollback()
	if n, pruneErr := Prune(ctx, db, 90*24*time.Hour); pruneErr != nil || n != 1 {
		t.Fatalf("Prune = %d, %v, want 1", n, pruneErr)
	}
}

func holdPruneLock(ctx context.Context, t *testing.T, tx *sql.Tx) {
	t.Helper()
	var locked bool
	if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock(hashtext('intercert.prune.' || current_schema()))").Scan(&locked); err != nil || !locked {
		t.Fatalf("lock = %v, %v", locked, err)
	}
}
