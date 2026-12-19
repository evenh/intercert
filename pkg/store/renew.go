package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ClaimRenewal makes a claim for a forced renewal of a DNS name. Only one replica can hold the
// claim of a name. The claim succeeds in two cases:
//   - The last renewal finished and the claim is older than the interval.
//   - The last renewal did not finish and its lease ended. The replica that held the claim has
//     stopped.
//
// The result is the time of the claim, or zero if the claim failed. The time identifies the claim.
// The holder gives it to ExtendRenewal before the lease ends, and to FinishRenewal or
// ReleaseRenewal at the end, so that a holder whose lease ended cannot change the claim of another
// replica. If the claim fails, wait tells how long until the next claim can succeed.
func ClaimRenewal(ctx context.Context, db Querier, dnsName string, interval, lease time.Duration) (time.Time, time.Duration, error) {
	var at time.Time
	err := db.QueryRowContext(ctx, `
		INSERT INTO renew_claims (dns_name, claimed, lease) VALUES ($1, now(), now() + make_interval(secs => $3))
		ON CONFLICT (dns_name) DO UPDATE SET claimed = now(), lease = now() + make_interval(secs => $3)
		WHERE CASE WHEN renew_claims.lease IS NULL
			THEN renew_claims.claimed <= now() - make_interval(secs => $2)
			ELSE renew_claims.lease <= now() END
		RETURNING claimed`, dnsName, interval.Seconds(), lease.Seconds()).Scan(&at)
	if err == nil {
		return at, 0, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, 0, fmt.Errorf("claim the renewal of %s: %w", dnsName, err)
	}
	var remaining float64
	if err = db.QueryRowContext(ctx, `
		SELECT extract(epoch FROM CASE WHEN lease IS NULL THEN claimed + make_interval(secs => $2) ELSE lease END - now())
		FROM renew_claims WHERE dns_name = $1`,
		dnsName, interval.Seconds()).Scan(&remaining); err != nil {
		return time.Time{}, 0, fmt.Errorf("read the claim of %s: %w", dnsName, err)
	}
	return time.Time{}, time.Duration(max(remaining, 1) * float64(time.Second)), nil
}

// ExtendRenewal moves the end of the lease of the claim to now plus lease.
func ExtendRenewal(ctx context.Context, db Execer, dnsName string, claimed time.Time, lease time.Duration) error {
	if _, err := db.ExecContext(ctx,
		"UPDATE renew_claims SET lease = now() + make_interval(secs => $3) WHERE dns_name = $1 AND claimed = $2 AND lease IS NOT NULL",
		dnsName, claimed, lease.Seconds()); err != nil {
		return fmt.Errorf("extend the renewal claim of %s: %w", dnsName, err)
	}
	return nil
}

// FinishRenewal ends the lease of the claim. The claim then blocks the next renewal of the name
// until the interval ends.
func FinishRenewal(ctx context.Context, db Execer, dnsName string, claimed time.Time) error {
	if _, err := db.ExecContext(ctx, "UPDATE renew_claims SET lease = NULL WHERE dns_name = $1 AND claimed = $2", dnsName, claimed); err != nil {
		return fmt.Errorf("finish the renewal claim of %s: %w", dnsName, err)
	}
	return nil
}

// ReleaseRenewal removes the claim, for example after a failed renewal.
func ReleaseRenewal(ctx context.Context, db Execer, dnsName string, claimed time.Time) error {
	if _, err := db.ExecContext(ctx, "DELETE FROM renew_claims WHERE dns_name = $1 AND claimed = $2", dnsName, claimed); err != nil {
		return fmt.Errorf("release the renewal claim of %s: %w", dnsName, err)
	}
	return nil
}
