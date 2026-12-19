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
	"net/netip"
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

// The TCP keepalive of a database connection, on the side of the server and of the replica.
// Each side finds a peer that stopped without a close in about one minute. The default of Go
// is 15 seconds idle and 9 probes, and the kernel default is hours.
const (
	keepAliveIdle     = 30 * time.Second
	keepAliveInterval = 10 * time.Second
	keepAliveCount    = 3
)

// Session timeouts that Open sets on each connection. A parameter in the database URL has
// priority. The lock timeout also applies to advisory locks, so a transaction
// that waits for a lock cannot hold a connection of the pool for a long time. The ponytail
// limit: the statement timeout is also the longest query of a replica, so a very large history
// can need a higher value in the URL.
func sessionDefaults() map[string]string {
	return map[string]string{
		"application_name":                    "intercert",
		"statement_timeout":                   "60s",
		"lock_timeout":                        "10s",
		"idle_in_transaction_session_timeout": "60s",
		// The database ends the session of a replica that stopped and releases its locks.
		"tcp_keepalives_idle":              keepAliveIdle.String(),
		"tcp_keepalives_interval":          keepAliveInterval.String(),
		"tcp_keepalives_count":             strconv.Itoa(keepAliveCount),
		"client_connection_check_interval": "10s",
	}
}

// Open connects to the Postgres database at url and applies the migrations.
func Open(ctx context.Context, url string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse the database URL: %w", err)
	}
	return openConfig(ctx, cfg)
}

// UnverifiedTLS reports whether the connection to a host in url that is not local can be made
// without a verified server certificate. If so, it also returns the sslmode. A local host is a Unix
// socket or a loopback address. If url is not valid, it returns false, because Open reports the
// error.
func UnverifiedTLS(url string) (string, bool) {
	cfg, err := pgconn.ParseConfig(url)
	// The sslmode applies to all hosts. sslmode=require with sslrootcert verifies the certificate.
	if err != nil || (cfg.TLSConfig != nil && (!cfg.TLSConfig.InsecureSkipVerify || cfg.TLSConfig.VerifyPeerCertificate != nil)) {
		return "", false
	}
	remote := !localHost(cfg.Host)
	for _, f := range cfg.Fallbacks {
		remote = remote || !localHost(f.Host)
	}
	if !remote {
		return "", false
	}
	// pgx gives allow and prefer as a fallback to the same host with the other TLS configuration.
	fallback := len(cfg.Fallbacks) > 0 && cfg.Fallbacks[0].Host == cfg.Host && cfg.Fallbacks[0].Port == cfg.Port
	switch {
	case cfg.TLSConfig == nil && fallback:
		return "allow", true
	case cfg.TLSConfig == nil:
		return "disable", true
	case fallback:
		return "prefer", true
	default:
		return "require", true
	}
}

// localHost reports whether host is a Unix socket directory or a loopback address.
func localHost(host string) bool {
	if strings.HasPrefix(host, "/") || host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func openConfig(ctx context.Context, cfg *pgx.ConnConfig) (*sql.DB, error) {
	for name, value := range sessionDefaults() {
		if _, set := cfg.RuntimeParams[name]; !set {
			cfg.RuntimeParams[name] = value
		}
	}
	// The replica finds a connection that a failover left half-open.
	cfg.DialFunc = (&net.Dialer{KeepAliveConfig: net.KeepAliveConfig{
		Enable: true, Idle: keepAliveIdle, Interval: keepAliveInterval, Count: keepAliveCount,
	}}).DialContext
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
	// migrationFirstDelay and migrationMaxDelay are the limits of the wait between two tries
	// of a migration. The wait doubles after each try.
	migrationFirstDelay = 500 * time.Millisecond
	migrationMaxDelay   = 8 * time.Second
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
	if _, err = conn.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS schema_version (migration_version integer PRIMARY KEY)"); err != nil {
		return fmt.Errorf("create the schema_version table: %w", err)
	}
	var current int
	if err = conn.QueryRowContext(ctx, "SELECT coalesce(max(migration_version), 0) FROM schema_version").Scan(&current); err != nil {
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
	delay := migrationFirstDelay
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
		delay = min(delay*2, migrationMaxDelay)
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
		_, err := conn.ExecContext(ctx, "INSERT INTO schema_version (migration_version) VALUES ($1)", version)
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
	if _, err = tx.ExecContext(ctx, "INSERT INTO schema_version (migration_version) VALUES ($1)", version); err != nil {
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
