package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// Execer runs a statement. [*sql.DB] and [*sql.Tx] implement it, so a decision and its audit entry
// can be in one transaction.
type Execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// InTx runs fn in a transaction. If fn returns an error, InTx rolls back the transaction.
func InTx(ctx context.Context, db *sql.DB, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin a transaction: %w", err)
	}
	if err = fn(tx); err != nil {
		return errors.Join(err, tx.Rollback())
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// xactLock takes the advisory lock key until the end of tx.
func xactLock(ctx context.Context, tx *sql.Tx, key string) error {
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(hashtext($1))", key); err != nil {
		return fmt.Errorf("lock %s: %w", key, err)
	}
	return nil
}

// queryAll runs the query and returns the result of scan for each row.
func queryAll[T any](ctx context.Context, db Querier, scan func(*sql.Rows) (T, error), query string, args ...any) ([]T, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var all []T
	for rows.Next() {
		v, scanErr := scan(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		all = append(all, v)
	}
	return all, rows.Err()
}

// AdminAction is an action of an administrator.
type AdminAction struct {
	Time      time.Time
	Actor     string
	Action    string
	MachineID string
	DNSNames  []string
	// Detail tells what the action changed, for an action that has no machine and no DNS name,
	// and for an action that deletes the machine.
	Detail string
}

// RecordAdminAction adds a to the audit table. The database sets the time.
func RecordAdminAction(ctx context.Context, db Execer, a AdminAction) error {
	if _, err := db.ExecContext(ctx,
		"INSERT INTO admin_audit (actor, admin_action, machine_id, dns_names, detail) VALUES ($1, $2, $3, $4, $5)",
		a.Actor, a.Action, a.MachineID, nonNil(a.DNSNames), a.Detail); err != nil {
		return fmt.Errorf("record the action %s: %w", a.Action, err)
	}
	return nil
}

// ListAdminActions returns the newest limit actions, the newest first.
func ListAdminActions(ctx context.Context, db *sql.DB, limit int) ([]AdminAction, error) {
	types := pgtype.NewMap()
	actions, err := queryAll(ctx, db, func(rows *sql.Rows) (AdminAction, error) {
		var a AdminAction
		err := rows.Scan(&a.Time, &a.Actor, &a.Action, &a.MachineID, types.SQLScanner(&a.DNSNames), &a.Detail)
		return a, err
	}, `
		SELECT occurred_at, actor, admin_action, machine_id, dns_names, detail
		FROM admin_audit ORDER BY occurred_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list the audit: %w", err)
	}
	return actions, nil
}
