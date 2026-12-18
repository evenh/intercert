package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// ACMEEvent is the result of one ACME order of the server.
type ACMEEvent struct {
	Time    time.Time
	DNSName string
	Success bool
	Renewal bool
	Error   string // Empty on success.
	// Problem is the ACME problem type of the error, if the CA answered with one. A failure
	// without a problem never reached the CA, for example a DNS provider error.
	Problem string
	// RetryAfter is the time that the CA gave for a new try, or the zero time.
	RetryAfter time.Time
}

// The time that a name waits after a failed order: PauseBase for the first failure, then twice as
// long for each failure, to PauseMax. cert-manager does the same, with 1 hour and 32 hours. The
// start is less, because an administrator can remove a pause. A time from the CA is never cut
// but at pauseHintMax.
const (
	PauseBase    = 10 * time.Minute
	PauseMax     = 32 * time.Hour
	pauseHintMax = 8 * 24 * time.Hour
)

// ACMEPause is a DNS name that waits for a new ACME order.
type ACMEPause struct {
	DNSName  string
	Failures int
	Until    time.Time
	Reason   string
}

// RecordACMEEvent stores the result of an ACME order. A success removes the pause of the name.
// A failure makes or extends the pause. The result is the pause, or nil.
func RecordACMEEvent(ctx context.Context, db *sql.DB, e ACMEEvent) (*ACMEPause, error) {
	name := strings.ToLower(e.DNSName)
	var pause *ACMEPause
	err := InTx(ctx, db, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			"INSERT INTO acme_events (dns_name, success, renewal, error, problem) VALUES ($1, $2, $3, $4, $5)",
			name, e.Success, e.Renewal, e.Error, e.Problem); err != nil {
			return fmt.Errorf("record the ACME event of %s: %w", name, err)
		}
		if e.Success {
			return ClearACMEPause(ctx, tx, name)
		}
		var failures int
		err := tx.QueryRowContext(ctx, "SELECT failures FROM acme_pauses WHERE dns_name = $1 FOR UPDATE", name).Scan(&failures)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("read the pause of %s: %w", name, err)
		}
		failures++
		delay := min(PauseBase<<min(failures-1, 12), PauseMax) //nolint:mnd // The shift stops at 12 so it cannot overflow.
		until := time.Now().Add(delay)
		if hint := e.RetryAfter; hint.After(until) {
			until = minTime(hint, time.Now().Add(pauseHintMax))
		}
		p := ACMEPause{DNSName: name, Failures: failures, Until: until, Reason: e.Error}
		if _, err = tx.ExecContext(ctx, `
			INSERT INTO acme_pauses (dns_name, failures, until, reason) VALUES ($1, $2, $3, $4)
			ON CONFLICT (dns_name) DO UPDATE SET failures = $2, until = $3, reason = $4, updated = now()`,
			p.DNSName, p.Failures, p.Until, p.Reason); err != nil {
			return fmt.Errorf("write the pause of %s: %w", name, err)
		}
		pause = &p
		return nil
	})
	return pause, err
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// ACMEPauseOf returns the pause of a DNS name, or nil if the name has no pause now.
func ACMEPauseOf(ctx context.Context, db Querier, dnsName string) (*ACMEPause, error) {
	var p ACMEPause
	err := db.QueryRowContext(ctx, "SELECT dns_name, failures, until, reason FROM acme_pauses WHERE dns_name = $1 AND until > now()",
		strings.ToLower(dnsName)).Scan(&p.DNSName, &p.Failures, &p.Until, &p.Reason)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil //nolint:nilnil // No pause is not an error.
	}
	if err != nil {
		return nil, fmt.Errorf("read the pause of %s: %w", dnsName, err)
	}
	return &p, nil
}

// ListACMEPauses returns the pauses that are not over, the one that ends first at the top.
func ListACMEPauses(ctx context.Context, db *sql.DB) ([]ACMEPause, error) {
	rows, err := db.QueryContext(ctx, "SELECT dns_name, failures, until, reason FROM acme_pauses WHERE until > now() ORDER BY until, dns_name")
	if err != nil {
		return nil, fmt.Errorf("list the pauses: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var pauses []ACMEPause
	for rows.Next() {
		var p ACMEPause
		if err = rows.Scan(&p.DNSName, &p.Failures, &p.Until, &p.Reason); err != nil {
			return nil, fmt.Errorf("list the pauses: %w", err)
		}
		pauses = append(pauses, p)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list the pauses: %w", err)
	}
	return pauses, nil
}

// ClearACMEPause removes the pause of a DNS name, with its count of failures.
func ClearACMEPause(ctx context.Context, db Execer, dnsName string) error {
	if _, err := db.ExecContext(ctx, "DELETE FROM acme_pauses WHERE dns_name = $1", strings.ToLower(dnsName)); err != nil {
		return fmt.Errorf("remove the pause of %s: %w", dnsName, err)
	}
	return nil
}

// ListACMEEvents returns the events since the time, the newest first.
func ListACMEEvents(ctx context.Context, db *sql.DB, since time.Time) ([]ACMEEvent, error) {
	rows, err := db.QueryContext(ctx,
		"SELECT time, dns_name, success, renewal, error, problem FROM acme_events WHERE time >= $1 ORDER BY time DESC", since)
	if err != nil {
		return nil, fmt.Errorf("list ACME events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var events []ACMEEvent
	for rows.Next() {
		var e ACMEEvent
		if err = rows.Scan(&e.Time, &e.DNSName, &e.Success, &e.Renewal, &e.Error, &e.Problem); err != nil {
			return nil, fmt.Errorf("list ACME events: %w", err)
		}
		events = append(events, e)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list ACME events: %w", err)
	}
	return events, nil
}

// AllowOrder records a new ACME order of a machine for a name. It reports whether the machine
// can start the order. A machine can start orders for fewer than limit names in the window. A
// name that the machine already ordered in the window does not count again, so a machine that
// asks again for one name does not use its limit. The database holds the count, so all replicas
// share the limit.
func AllowOrder(ctx context.Context, db *sql.DB, machineID, dnsName string, limit int, window time.Duration) (bool, error) {
	dnsName = strings.ToLower(dnsName)
	allowed := false
	err := InTx(ctx, db, func(tx *sql.Tx) error {
		// The lock makes two replicas count one after the other for the same machine.
		var one int
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext($1))) AS l", "intercert.orders."+machineID).Scan(&one); err != nil {
			return fmt.Errorf("lock the orders of machine %s: %w", machineID, err)
		}
		var n int
		var again bool
		if err := tx.QueryRowContext(ctx, `
			SELECT count(*), coalesce(bool_or(dns_name = $3), false) FROM machine_orders
			WHERE machine_id = $1 AND time > now() - make_interval(secs => $2)`,
			machineID, window.Seconds(), dnsName).Scan(&n, &again); err != nil {
			return fmt.Errorf("count the orders of machine %s: %w", machineID, err)
		}
		if again {
			allowed = true
			return nil
		}
		if n >= limit {
			return nil
		}
		allowed = true
		if _, err := tx.ExecContext(ctx, "INSERT INTO machine_orders (machine_id, dns_name) VALUES ($1, $2)", machineID, dnsName); err != nil {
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
		"DELETE FROM acme_pauses WHERE until < now() - make_interval(secs => $1)",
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
