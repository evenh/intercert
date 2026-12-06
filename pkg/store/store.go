// Package store keeps the state of the server in Postgres.
package store

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

//go:embed migrations/*.sql
var migrations embed.FS

// migrationLockID is the key of the advisory lock that serializes migrations across replicas.
const migrationLockID = 7_423_617_001

// Open connects to the Postgres database at url and applies the migrations.
func Open(ctx context.Context, url string) (*sql.DB, error) {
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("parse the database URL: %w", err)
	}
	return openConfig(ctx, cfg)
}

func openConfig(ctx context.Context, cfg *pgx.ConnConfig) (*sql.DB, error) {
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

// migrate applies each migrations/NNN_*.sql file with a number above the schema version.
// One transaction holds all migrations and the advisory lock, so replicas that start at the
// same time apply each migration once.
func migrate(ctx context.Context, db *sql.DB) error {
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	slices.Sort(files)

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin the migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }() // Rollback after Commit does nothing.

	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", migrationLockID); err != nil {
		return fmt.Errorf("lock the schema: %w", err)
	}
	if _, err = tx.ExecContext(ctx,
		"CREATE TABLE IF NOT EXISTS schema_version (version integer NOT NULL)"); err != nil {
		return fmt.Errorf("create the schema_version table: %w", err)
	}
	var current int
	if err = tx.QueryRowContext(ctx,
		"SELECT coalesce(max(version), 0) FROM schema_version").Scan(&current); err != nil {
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
		if _, err = tx.ExecContext(ctx, string(script)); err != nil {
			return fmt.Errorf("apply %s: %w", file, err)
		}
		if _, err = tx.ExecContext(ctx, "INSERT INTO schema_version (version) VALUES ($1)", version); err != nil {
			return fmt.Errorf("record %s: %w", file, err)
		}
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit the migration: %w", err)
	}
	return nil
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
