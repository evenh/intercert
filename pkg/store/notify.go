package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
)

const (
	// renewedChannel is the notification channel for renewed certificates. The payload is the
	// DNS name.
	renewedChannel = "certmagic_renewed"
	// listenRetryFirst and listenRetryLongest limit the time before the listener connects again.
	listenRetryFirst   = time.Second
	listenRetryLongest = 30 * time.Second
)

// NotifyRenewed tells all replicas that the certificate for dnsName was renewed.
func NotifyRenewed(ctx context.Context, db *sql.DB, dnsName string) error {
	if _, err := db.ExecContext(ctx, "SELECT pg_notify($1, $2)", renewedChannel, dnsName); err != nil {
		return fmt.Errorf("notify the renewal of %s: %w", dnsName, err)
	}
	return nil
}

// ListenRenewed calls handle with the DNS name of each renewal notification until ctx is
// canceled. It holds one connection of db. If the connection fails, ListenRenewed connects
// again with backoff. Postgres does not keep notifications for a connection that is down, so
// the notifications of that time are lost. The hourly reconcile of the clients gets them.
func ListenRenewed(ctx context.Context, db *sql.DB, logger *slog.Logger, handle func(dnsName string)) {
	delay := listenRetryFirst
	for {
		start := time.Now()
		err := listen(ctx, db, handle)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > listenRetryLongest {
			delay = listenRetryFirst // The connection worked for some time.
		}
		logger.WarnContext(ctx, "the renewal listener stopped, renewal notifications are lost until it connects again",
			"error", err, "retry_in", delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = min(delay*2, listenRetryLongest) //nolint:mnd // Exponential backoff.
	}
}

// listen runs LISTEN on its own connection and calls handle for each notification. It always
// returns an error. The connection is closed and not returned to the pool, because it is still
// in LISTEN mode.
func listen(ctx context.Context, db *sql.DB, handle func(string)) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("get a connection: %w", err)
	}
	defer func() { _ = conn.Close() }()
	return conn.Raw(func(driverConn any) error {
		stdlibConn, ok := driverConn.(*stdlib.Conn)
		if !ok {
			return errors.New("the database driver is not pgx")
		}
		pg := stdlibConn.Conn()
		if _, execErr := pg.Exec(ctx, "LISTEN "+renewedChannel); execErr != nil {
			return fmt.Errorf("%w: listen: %w", driver.ErrBadConn, execErr)
		}
		for {
			notification, waitErr := pg.WaitForNotification(ctx)
			if waitErr != nil {
				return fmt.Errorf("%w: wait for a notification: %w", driver.ErrBadConn, waitErr)
			}
			handle(notification.Payload)
		}
	})
}
