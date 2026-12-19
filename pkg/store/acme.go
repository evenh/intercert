package store

import (
	"context"
	"database/sql"
	"encoding/json"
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
		// The result ends the order, also a failed one.
		if _, err := tx.ExecContext(ctx, "DELETE FROM acme_orders WHERE dns_name = $1", name); err != nil {
			return fmt.Errorf("end the order of %s: %w", name, err)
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

// MaxOrderAge is the longest time that an order can run. ListOrders ignores an older row, which
// a replica that stopped during an order left.
const MaxOrderAge = 15 * time.Minute

// ACMEOrder is an ACME order that runs now.
type ACMEOrder struct {
	DNSName string
	Renewal bool
	Started time.Time
}

// StartOrder records that an ACME order for dnsName runs now.
func StartOrder(ctx context.Context, db Execer, dnsName string, renewal bool) error {
	if _, err := db.ExecContext(ctx, `
		INSERT INTO acme_orders (dns_name, renewal) VALUES ($1, $2)
		ON CONFLICT (dns_name) DO UPDATE SET renewal = $2, started = now()`,
		strings.ToLower(dnsName), renewal); err != nil {
		return fmt.Errorf("record the order of %s: %w", dnsName, err)
	}
	return nil
}

// ListOrders returns the orders that run now, the oldest first.
func ListOrders(ctx context.Context, db *sql.DB) ([]ACMEOrder, error) {
	rows, err := db.QueryContext(ctx,
		"SELECT dns_name, renewal, started FROM acme_orders WHERE started > now() - make_interval(secs => $1) ORDER BY started, dns_name",
		MaxOrderAge.Seconds())
	if err != nil {
		return nil, fmt.Errorf("list the orders: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var orders []ACMEOrder
	for rows.Next() {
		var o ACMEOrder
		if err = rows.Scan(&o.DNSName, &o.Renewal, &o.Started); err != nil {
			return nil, fmt.Errorf("list the orders: %w", err)
		}
		orders = append(orders, o)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list the orders: %w", err)
	}
	return orders, nil
}

// CertificateRecord is a certificate that the server got.
type CertificateRecord struct {
	DNSName  string
	SHA256   string
	Info     json.RawMessage // The CertificateInfo of the API, as protojson.
	Renewal  bool
	Obtained time.Time
}

// RecordCertificate stores a certificate that the server got. A certificate that is in the
// history already does not change it.
func RecordCertificate(ctx context.Context, db Execer, c CertificateRecord) error {
	if _, err := db.ExecContext(ctx, `
		INSERT INTO certificate_history (dns_name, sha256, info, renewal) VALUES ($1, $2, $3, $4)
		ON CONFLICT (dns_name, sha256) DO NOTHING`,
		strings.ToLower(c.DNSName), c.SHA256, []byte(c.Info), c.Renewal); err != nil {
		return fmt.Errorf("record a certificate of %s: %w", c.DNSName, err)
	}
	return nil
}

// ListCertificateHistory returns the certificates in the history, the newest first.
func ListCertificateHistory(ctx context.Context, db *sql.DB) ([]CertificateRecord, error) {
	rows, err := db.QueryContext(ctx,
		"SELECT dns_name, sha256, info, renewal, obtained FROM certificate_history ORDER BY obtained DESC, id DESC")
	if err != nil {
		return nil, fmt.Errorf("list the certificate history: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var records []CertificateRecord
	for rows.Next() {
		var c CertificateRecord
		var info []byte
		if err = rows.Scan(&c.DNSName, &c.SHA256, &info, &c.Renewal, &c.Obtained); err != nil {
			return nil, fmt.Errorf("list the certificate history: %w", err)
		}
		c.Info = info
		records = append(records, c)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list the certificate history: %w", err)
	}
	return records, nil
}

// ListACMEEvents returns the events since the time, the newest first.
func ListACMEEvents(ctx context.Context, db *sql.DB, since time.Time) ([]ACMEEvent, error) {
	rows, err := db.QueryContext(ctx,
		"SELECT at, dns_name, success, renewal, error, problem FROM acme_events WHERE at >= $1 ORDER BY at DESC", since)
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
			WHERE machine_id = $1 AND at > now() - make_interval(secs => $2)`,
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

// pruneTimeout is the longest time of the removal from one table.
const pruneTimeout = 5 * time.Minute

// Prune removes the history that is older than the retention: the audit of the administrators,
// the ACME events, the orders of the machines and the certificate history. It returns the number
// of rows that it removed. Each table has its own transaction, so that a table with a large
// backlog does not stop the removal from the other tables.
func Prune(ctx context.Context, db *sql.DB, retention time.Duration) (int64, error) {
	var total int64
	var errs []error
	for _, q := range []string{
		"DELETE FROM admin_audit WHERE at < now() - make_interval(secs => $1)",
		"DELETE FROM acme_events WHERE at < now() - make_interval(secs => $1)",
		"DELETE FROM machine_orders WHERE at < now() - make_interval(secs => $1)",
		"DELETE FROM renew_claims WHERE claimed < now() - make_interval(secs => $1)",
		"DELETE FROM acme_pauses WHERE until < now() - make_interval(secs => $1)",
		"DELETE FROM acme_orders WHERE started < now() - make_interval(secs => $1)",
		"DELETE FROM certificate_status WHERE reported < now() - make_interval(secs => $1)",
		"DELETE FROM certificate_history WHERE obtained < now() - make_interval(secs => $1)",
	} {
		n, err := pruneTable(ctx, db, q, retention)
		total += n
		if err != nil {
			errs = append(errs, err)
		}
	}
	return total, errors.Join(errs...)
}

// pruneTable runs the DELETE q in a transaction. One replica prunes at a time. A replica that does
// not get the lock skips the table, because the other replica does the same work. The key has the
// schema, so two deployments in one database do not block each other.
// ponytail: one DELETE for each table. If a backlog is larger than the statement timeout can
// remove, raise statement_timeout in the database URL, or delete in batches.
func pruneTable(ctx context.Context, db *sql.DB, q string, retention time.Duration) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, pruneTimeout)
	defer cancel()
	var n int64
	err := InTx(ctx, db, func(tx *sql.Tx) error {
		var locked bool
		if err := tx.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock(hashtext('intercert.prune.' || current_schema()))").Scan(&locked); err != nil {
			return fmt.Errorf("lock the removal of old history: %w", err)
		}
		if !locked {
			return nil
		}
		res, err := tx.ExecContext(ctx, q, retention.Seconds())
		if err != nil {
			return fmt.Errorf("remove old history (%s): %w", q, err)
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return n, err
}
