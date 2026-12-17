package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ClaimRenewal makes a claim for a forced renewal of a DNS name. It succeeds if the name has no
// claim that is newer than the interval. Only one replica can hold the claim of a name. If the
// claim fails, wait tells how long until the next claim can succeed.
func ClaimRenewal(ctx context.Context, db Querier, dnsName string, interval time.Duration) (bool, time.Duration, error) {
	var at time.Time
	err := db.QueryRowContext(ctx, `
		INSERT INTO renew_claims (dns_name, claimed) VALUES ($1, now())
		ON CONFLICT (dns_name) DO UPDATE SET claimed = now()
		WHERE renew_claims.claimed <= now() - make_interval(secs => $2)
		RETURNING claimed`, dnsName, interval.Seconds()).Scan(&at)
	if err == nil {
		return true, 0, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, 0, fmt.Errorf("claim the renewal of %s: %w", dnsName, err)
	}
	var remaining float64
	if err = db.QueryRowContext(ctx, "SELECT extract(epoch FROM claimed + make_interval(secs => $2) - now()) FROM renew_claims WHERE dns_name = $1",
		dnsName, interval.Seconds()).Scan(&remaining); err != nil {
		return false, 0, fmt.Errorf("read the claim of %s: %w", dnsName, err)
	}
	return false, time.Duration(max(remaining, 1) * float64(time.Second)), nil
}

// ReleaseRenewal removes the claim of a DNS name, for example after a failed renewal.
func ReleaseRenewal(ctx context.Context, db Execer, dnsName string) error {
	if _, err := db.ExecContext(ctx, "DELETE FROM renew_claims WHERE dns_name = $1", dnsName); err != nil {
		return fmt.Errorf("release the renewal claim of %s: %w", dnsName, err)
	}
	return nil
}
