// Package store keeps the state of the server in Postgres.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

//go:embed migrations/*.sql
var migrations embed.FS

// migrationLockID is the key of the advisory lock that serializes migrations across replicas.
const migrationLockID = 7_423_617_001

// Session timeouts that Open sets on each connection, in milliseconds. A parameter in the
// database URL has priority. The lock timeout also applies to advisory locks, so a transaction
// that waits for a lock cannot hold a connection of the pool for a long time. The ponytail
// limit: the statement timeout is also the longest query of a replica, so a very large history
// can need a higher value in the URL.
func sessionDefaults() map[string]string {
	return map[string]string{
		"application_name":                    "intercert",
		"statement_timeout":                   "60000",
		"lock_timeout":                        "10000",
		"idle_in_transaction_session_timeout": "60000",
		// The database finds a replica that stopped without a close in about one minute, and
		// then ends its session and releases its locks.
		"tcp_keepalives_idle":              "30",
		"tcp_keepalives_interval":          "10",
		"tcp_keepalives_count":             "3",
		"client_connection_check_interval": "10000",
	}
}

// keepAlive makes the replica find a connection that a failover left half-open in about one
// minute. The default of Go is 15 seconds idle and 9 probes, and the kernel default is hours.
var keepAlive = net.KeepAliveConfig{Enable: true, Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3} //nolint:gochecknoglobals,mnd // A fixed configuration.

// Open connects to the Postgres database at url and applies the migrations.
func Open(ctx context.Context, url string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse the database URL: %w", err)
	}
	return openConfig(ctx, cfg)
}

func openConfig(ctx context.Context, cfg *pgx.ConnConfig) (*sql.DB, error) {
	for name, value := range sessionDefaults() {
		if _, set := cfg.RuntimeParams[name]; !set {
			cfg.RuntimeParams[name] = value
		}
	}
	cfg.DialFunc = (&net.Dialer{KeepAliveConfig: keepAlive}).DialContext
	db := stdlib.OpenDB(*cfg)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("connect to the database: %w", err)
	}
	if err := migrate(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

const (
	// migrationLockTimeout is the longest time that a migration waits for a table lock. DDL
	// that waits for a lock also blocks each query that comes after it, so it must give up fast.
	migrationLockTimeout = "3s"
	// migrationAttempts is the number of tries for a migration that cannot get its lock.
	migrationAttempts = 10
	// noTransaction at the start of a migration file means that the file has one statement
	// that cannot run in a transaction, for example CREATE INDEX CONCURRENTLY.
	noTransaction = "-- intercert:no-transaction"
	// lockPollInterval is the time between two tries to get the lock of the migrations.
	lockPollInterval = 200 * time.Millisecond
	// lockNotAvailable is the SQLSTATE of a lock timeout.
	lockNotAvailable = "55P03"
)

// migrate applies each migrations/NNN_*.sql file with a number above the schema version.
// A session lock serializes the migrations of replicas that start at the same time. Each file
// runs in its own transaction, with a short lock timeout. If the lock times out, migrate tries
// again with a wait, so a long query on another replica does not block the tables.
func migrate(ctx context.Context, db *sql.DB) error {
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	slices.Sort(files)

	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("get a connection for the migrations: %w", err)
	}
	defer func() { _ = conn.Close() }()
	// A migration can be slow, so the limits do not apply to it.
	if _, err = conn.ExecContext(ctx, "SET lock_timeout = 0; SET statement_timeout = 0"); err != nil {
		return fmt.Errorf("set the timeouts for the migrations: %w", err)
	}
	if err = lockSchema(ctx, conn); err != nil {
		return err
	}
	defer func() {
		// The connection goes back to the pool, so it must not keep the lock or the timeouts.
		bg := context.WithoutCancel(ctx)
		_, _ = conn.ExecContext(bg, "SELECT pg_advisory_unlock($1)", migrationLockID)
		_, _ = conn.ExecContext(bg, "RESET lock_timeout; RESET statement_timeout")
	}()
	if _, err = conn.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS schema_version (version integer PRIMARY KEY)"); err != nil {
		return fmt.Errorf("create the schema_version table: %w", err)
	}
	var current int
	if err = conn.QueryRowContext(ctx, "SELECT coalesce(max(version), 0) FROM schema_version").Scan(&current); err != nil {
		return fmt.Errorf("read the schema version: %w", err)
	}

	for _, file := range files {
		var version int
		if version, err = migrationVersion(file); err != nil {
			return err
		}
		if version <= current {
			continue
		}
		var script []byte
		if script, err = migrations.ReadFile(file); err != nil {
			return err
		}
		if err = applyMigration(ctx, conn, file, version, string(script)); err != nil {
			return err
		}
	}
	return nil
}

// lockSchema waits for the session lock of the migrations. It tries again with short queries and
// does not wait inside one long query. A waiting query holds a snapshot, and CREATE INDEX
// CONCURRENTLY of the replica that has the lock waits for all snapshots. Then both would wait
// for each other.
func lockSchema(ctx context.Context, conn *sql.Conn) error {
	for {
		var locked bool
		if err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", migrationLockID).Scan(&locked); err != nil {
			return fmt.Errorf("lock the schema: %w", err)
		}
		if locked {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("lock the schema: %w", ctx.Err())
		case <-time.After(lockPollInterval):
		}
	}
}

// applyMigration runs one migration file and records its version. It tries again if the lock
// times out.
func applyMigration(ctx context.Context, conn *sql.Conn, file string, version int, script string) error {
	delay := 500 * time.Millisecond //nolint:mnd // The first wait. It doubles up to 8 seconds.
	for attempt := 1; ; attempt++ {
		err := runMigration(ctx, conn, version, script)
		if err == nil {
			return nil
		}
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != lockNotAvailable || attempt == migrationAttempts {
			return fmt.Errorf("apply %s: %w", file, err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("apply %s: %w", file, ctx.Err())
		case <-time.After(delay):
		}
		delay = min(delay*2, 8*time.Second) //nolint:mnd // Exponential backoff.
	}
}

func runMigration(ctx context.Context, conn *sql.Conn, version int, script string) error {
	if strings.HasPrefix(script, noTransaction) {
		// Without a transaction, the file must hold one statement. The version is recorded
		// after it, so a failure between the two repeats a statement that must be safe to repeat.
		if _, err := conn.ExecContext(ctx, "SET lock_timeout = '"+migrationLockTimeout+"'"); err != nil {
			return err
		}
		defer func() { _, _ = conn.ExecContext(context.WithoutCancel(ctx), "SET lock_timeout = 0") }()
		if _, err := conn.ExecContext(ctx, script); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, "INSERT INTO schema_version (version) VALUES ($1)", version)
		return err
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // Rollback after Commit does nothing.
	if _, err = tx.ExecContext(ctx, "SET LOCAL lock_timeout = '"+migrationLockTimeout+"'"); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, script); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO schema_version (version) VALUES ($1)", version); err != nil {
		return err
	}
	return tx.Commit()
}

// migrationVersion returns NNN from "migrations/NNN_name.sql".
func migrationVersion(file string) (int, error) {
	prefix, _, found := strings.Cut(path.Base(file), "_")
	version, err := strconv.Atoi(prefix)
	if !found || err != nil || version <= 0 {
		return 0, fmt.Errorf("migration %s does not start with a positive number and an underscore", file)
	}
	return version, nil
}
