package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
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
	// ChannelReconcile is for a request that a machine asks for its certificates again. The
	// payload is JSON with the machine ID. An empty machine ID means all machines.
	ChannelReconcile = "intercert_reconcile"
	// ChannelMachine is for a machine that an administrator denied, revoked or deleted. The payload
	// is the machine ID. Each replica drops its cached state of the machine and ends its renewal
	// streams.
	ChannelMachine = "intercert_machine"
)

const (
	// listenRetryFirst and listenRetryLongest limit the time before the listener connects again.
	listenRetryFirst   = time.Second
	listenRetryLongest = 30 * time.Second
	// pingMargin is the time before a ping that gap must cover.
	pingMargin = 5 * time.Second
	// gapTimeout is the longest time of gap. gap runs while the listener holds its connection.
	gapTimeout = time.Minute
)

// pingInterval is the time between two pings of an idle listener connection. A connection that
// the network dropped without a close is found after this time. It is a variable for the tests.
var pingInterval = 20 * time.Second //nolint:gochecknoglobals // Changed only by a test.

// pingTimeout is the longest time of a ping. A ping that takes longer means that the connection
// does not work. It is a variable for the tests.
var pingTimeout = 10 * time.Second //nolint:gochecknoglobals // Changed only by a test.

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
// connection that is down, so the notifications of that time are lost.
//
// To limit the loss, Listen does two things. It pings the connection each pingInterval, so that
// it finds a connection that the network dropped without a close. After each new connection it
// calls gap with a time that is before the last notification that the replica could have got.
// gap must send again what happened since that time. If gap fails, Listen connects again and
// calls gap again with the same time. The first connection does not call gap.
func Listen(ctx context.Context, db *sql.DB, logger *slog.Logger, handle func(channel, payload string), gap func(ctx context.Context, since time.Time) error) {
	delay := listenRetryFirst
	var since time.Time // The database time of the last proof that the connection was alive.
	for {
		start := time.Now()
		err := listen(ctx, db, &since, handle, gap)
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
		delay = min(delay*2, listenRetryLongest)
	}
}

// listen runs LISTEN on its own connection and calls handle for each notification. It always
// returns an error. The connection is closed and not returned to the pool, because it is still
// in LISTEN mode. Before the first notification, it calls gap if since is not zero.
func listen(ctx context.Context, db *sql.DB, since *time.Time, handle func(channel, payload string), gap func(ctx context.Context, since time.Time) error) error {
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
		for _, channel := range []string{ChannelRenewed, ChannelCheck, ChannelCheckDone, ChannelReconcile, ChannelMachine, ChannelUnlock} {
			if _, execErr := pg.Exec(ctx, "LISTEN "+channel); execErr != nil {
				return fmt.Errorf("%w: listen: %w", driver.ErrBadConn, execErr)
			}
		}
		previous := *since
		if pingErr := ping(ctx, pg, since); pingErr != nil {
			return pingErr
		}
		if !previous.IsZero() && gap != nil {
			gapCtx, cancel := context.WithTimeout(ctx, gapTimeout)
			gapErr := gap(gapCtx, previous)
			cancel()
			if gapErr != nil {
				*since = previous // The next connection must send the same time again.
				return fmt.Errorf("%w: send the changes since the last connection: %w", driver.ErrBadConn, gapErr)
			}
		}
		return receive(ctx, pg, since, handle)
	})
}

// receive calls handle for each notification. It pings the connection each pingInterval, also
// when notifications arrive, so that since stays near the present.
func receive(ctx context.Context, pg *pgx.Conn, since *time.Time, handle func(channel, payload string)) error {
	pinged := time.Now()
	for {
		waitCtx, cancel := context.WithTimeout(ctx, pingInterval-time.Since(pinged))
		notification, err := pg.WaitForNotification(waitCtx)
		cancel()
		switch {
		case err == nil:
			handle(notification.Channel, notification.Payload)
		case ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded):
		default:
			return fmt.Errorf("%w: wait for a notification: %w", driver.ErrBadConn, err)
		}
		if time.Since(pinged) >= pingInterval {
			if err = ping(ctx, pg, since); err != nil {
				return err
			}
			pinged = time.Now()
		}
	}
}

// ping makes sure that the connection works. It sets since to the database time, less a margin
// for the notifications that are on their way.
func ping(ctx context.Context, pg *pgx.Conn, since *time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	var now time.Time
	if err := pg.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return fmt.Errorf("%w: ping: %w", driver.ErrBadConn, err)
	}
	*since = now.Add(-pingMargin)
	return nil
}
