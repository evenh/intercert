package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// ACMEEventRetention is how long the database keeps the result of an ACME order.
const ACMEEventRetention = 30 * 24 * time.Hour

// ACMEEvent is the result of one ACME order of the server.
type ACMEEvent struct {
	Time    time.Time
	DNSName string
	Success bool
	Renewal bool
	Error   string // Empty on success.
}

// RecordACMEEvent stores the result of an ACME order and removes the events that are older than
// ACMEEventRetention.
func RecordACMEEvent(ctx context.Context, db Execer, e ACMEEvent) error {
	if _, err := db.ExecContext(ctx,
		"INSERT INTO acme_events (dns_name, success, renewal, error) VALUES ($1, $2, $3, $4)",
		e.DNSName, e.Success, e.Renewal, e.Error); err != nil {
		return fmt.Errorf("record the ACME event of %s: %w", e.DNSName, err)
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM acme_events WHERE time < now() - make_interval(secs => $1)",
		ACMEEventRetention.Seconds()); err != nil {
		return fmt.Errorf("remove old ACME events: %w", err)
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
