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

// The notification channels between the replicas.
const (
	// ChannelRenewed is for renewed certificates. The payload is the DNS name.
	ChannelRenewed = "certmagic_renewed"
	// ChannelCheck is for check requests to a machine. The payload is JSON of the request.
	ChannelCheck = "intercert_check"
	// ChannelCheckDone is for answers to check requests. The payload is the check ID.
	ChannelCheckDone = "intercert_check_done"
)

const (
	// listenRetryFirst and listenRetryLongest limit the time before the listener connects again.
	listenRetryFirst   = time.Second
	listenRetryLongest = 30 * time.Second
)

// Notify sends payload to all replicas on channel.
func Notify(ctx context.Context, db *sql.DB, channel, payload string) error {
	if _, err := db.ExecContext(ctx, "SELECT pg_notify($1, $2)", channel, payload); err != nil {
		return fmt.Errorf("notify on %s: %w", channel, err)
	}
	return nil
}

// Listen calls handle with the channel and the payload of each notification on the channels
// of the replicas until ctx is canceled. It holds one connection of db. If the connection
// fails, Listen connects again with backoff. Postgres does not keep notifications for a
// connection that is down, so the notifications of that time are lost. The hourly reconcile of
// the clients gets the renewals, and a check request times out.
func Listen(ctx context.Context, db *sql.DB, logger *slog.Logger, handle func(channel, payload string)) {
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
		logger.WarnContext(ctx, "the listener stopped, notifications are lost until it connects again", "error", err, "retry_in", delay)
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
func listen(ctx context.Context, db *sql.DB, handle func(channel, payload string)) error {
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
		for _, channel := range []string{ChannelRenewed, ChannelCheck, ChannelCheckDone, ChannelUnlock} {
			if _, execErr := pg.Exec(ctx, "LISTEN "+channel); execErr != nil {
				return fmt.Errorf("%w: listen: %w", driver.ErrBadConn, execErr)
			}
		}
		for {
			notification, waitErr := pg.WaitForNotification(ctx)
			if waitErr != nil {
				return fmt.Errorf("%w: wait for a notification: %w", driver.ErrBadConn, waitErr)
			}
			handle(notification.Channel, notification.Payload)
		}
	})
}
