package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// ACMEEvent is the result of one ACME order of the server.
type ACMEEvent struct {
	Time    time.Time
	DNSName string
	Success bool
	Renewal bool
	Error   string // Empty on success.
}

// RecordACMEEvent stores the result of an ACME order.
func RecordACMEEvent(ctx context.Context, db Execer, e ACMEEvent) error {
	if _, err := db.ExecContext(ctx,
		"INSERT INTO acme_events (dns_name, success, renewal, error) VALUES ($1, $2, $3, $4)",
		e.DNSName, e.Success, e.Renewal, e.Error); err != nil {
		return fmt.Errorf("record the ACME event of %s: %w", e.DNSName, err)
	}
	return nil
}

// ListACMEEvents returns the events since the time, the newest first.
func ListACMEEvents(ctx context.Context, db *sql.DB, since time.Time) ([]ACMEEvent, error) {
	rows, err := db.QueryContext(ctx,
		"SELECT time, dns_name, success, renewal, error FROM acme_events WHERE time >= $1 ORDER BY time DESC", since)
	if err != nil {
		return nil, fmt.Errorf("list ACME events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var events []ACMEEvent
	for rows.Next() {
		var e ACMEEvent
		if err = rows.Scan(&e.Time, &e.DNSName, &e.Success, &e.Renewal, &e.Error); err != nil {
			return nil, fmt.Errorf("list ACME events: %w", err)
		}
		events = append(events, e)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list ACME events: %w", err)
	}
	return events, nil
}

// AllowOrder records a new ACME order of a machine if the machine started fewer than limit orders
// in the window. It reports whether the machine can start the order. The database holds the
// count, so all replicas share the limit.
func AllowOrder(ctx context.Context, db *sql.DB, machineID string, limit int, window time.Duration) (bool, error) {
	allowed := false
	err := InTx(ctx, db, func(tx *sql.Tx) error {
		// The lock makes two replicas count one after the other for the same machine.
		var one int
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext($1))) AS l", "intercert.orders."+machineID).Scan(&one); err != nil {
			return fmt.Errorf("lock the orders of machine %s: %w", machineID, err)
		}
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM machine_orders WHERE machine_id = $1 AND time > now() - make_interval(secs => $2)",
			machineID, window.Seconds()).Scan(&n); err != nil {
			return fmt.Errorf("count the orders of machine %s: %w", machineID, err)
		}
		if n >= limit {
			return nil
		}
		allowed = true
		if _, err := tx.ExecContext(ctx, "INSERT INTO machine_orders (machine_id) VALUES ($1)", machineID); err != nil {
			return fmt.Errorf("record an order of machine %s: %w", machineID, err)
		}
		return nil
	})
	return allowed, err
}

// Prune removes the history that is older than the retention: the audit of the administrators,
// the ACME events and the orders of the machines. It returns the number of rows that it removed.
func Prune(ctx context.Context, db *sql.DB, retention time.Duration) (int64, error) {
	var total int64
	for _, q := range []string{
		"DELETE FROM admin_audit WHERE at < now() - make_interval(secs => $1)",
		"DELETE FROM acme_events WHERE time < now() - make_interval(secs => $1)",
		"DELETE FROM machine_orders WHERE time < now() - make_interval(secs => $1)",
		"DELETE FROM renew_claims WHERE claimed < now() - make_interval(secs => $1)",
	} {
		res, err := db.ExecContext(ctx, q, retention.Seconds())
		if err != nil {
			return total, fmt.Errorf("remove old history: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}
