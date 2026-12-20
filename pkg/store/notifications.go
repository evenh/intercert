package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// The kinds of notification. ExpiryCheck is not a message. It lets one replica run the expiry check
// in each period.
const (
	NotifyOrderFailed = "order_failed"
	NotifyEnrolled    = "enrolled"
	NotifyExpiring    = "expiring"
	NotifyExpiryCheck = "expiry_check"
)

// ClaimNotification returns true if the caller can send the notification for the subject now. It
// returns false if a replica claimed the same kind and subject in the last period. The claim is one
// statement, so only one replica gets true.
func ClaimNotification(ctx context.Context, db Querier, kind, subject string, period time.Duration) (bool, error) {
	var claimed bool
	err := db.QueryRowContext(ctx, `
		INSERT INTO notifications (kind, subject) VALUES ($1, $2)
		ON CONFLICT (kind, subject) DO UPDATE SET sent_at = now()
		WHERE notifications.sent_at < now() - make_interval(secs => $3)
		RETURNING true`, kind, subject, period.Seconds()).Scan(&claimed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("claim the %s notification of %q: %w", kind, subject, err)
	}
	return true, nil
}

// ReleaseNotification removes a claim, so that the next event for the subject sends the message
// again. Use it if the message did not go out.
func ReleaseNotification(ctx context.Context, db Execer, kind, subject string) error {
	if _, err := db.ExecContext(ctx, "DELETE FROM notifications WHERE kind = $1 AND subject = $2", kind, subject); err != nil {
		return fmt.Errorf("release the %s notification of %q: %w", kind, subject, err)
	}
	return nil
}
