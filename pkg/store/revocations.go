package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// PendingRevocation is a replaced certificate that the CA did not revoke yet.
type PendingRevocation struct {
	ID          int64
	DNSName     string
	Certificate string // PEM, the public certificate only.
}

// AddPendingRevocation records that the CA must still revoke a certificate of dnsName. certPEM
// must not have a private key. It returns the ID of the new row.
func AddPendingRevocation(ctx context.Context, db Querier, dnsName, certPEM, reason string) (int64, error) {
	var id int64
	if err := db.QueryRowContext(ctx,
		"INSERT INTO pending_revocations (dns_name, certificate, error_message) VALUES ($1, $2, $3) RETURNING id",
		strings.ToLower(dnsName), certPEM, reason).Scan(&id); err != nil {
		return 0, fmt.Errorf("record the pending revocation of %s: %w", dnsName, err)
	}
	return id, nil
}

// DeletePendingRevocationByID removes the row of one replacement attempt.
func DeletePendingRevocationByID(ctx context.Context, db Execer, id int64) error {
	if _, err := db.ExecContext(ctx, "DELETE FROM pending_revocations WHERE id = $1", id); err != nil {
		return fmt.Errorf("remove pending revocation %d: %w", id, err)
	}
	return nil
}

// ListPendingRevocations returns the pending revocations of dnsName, the oldest first.
func ListPendingRevocations(ctx context.Context, db Querier, dnsName string) ([]PendingRevocation, error) {
	list, err := queryAll(ctx, db, func(rows *sql.Rows) (PendingRevocation, error) {
		var p PendingRevocation
		err := rows.Scan(&p.ID, &p.DNSName, &p.Certificate)
		return p, err
	}, "SELECT id, dns_name, certificate FROM pending_revocations WHERE dns_name = $1 ORDER BY id", strings.ToLower(dnsName))
	if err != nil {
		return nil, fmt.Errorf("list the pending revocations of %s: %w", dnsName, err)
	}
	return list, nil
}

// DeletePendingRevocation removes the pending revocations of a certificate, after the CA revoked
// it or after it expired.
func DeletePendingRevocation(ctx context.Context, db Execer, dnsName, certPEM string) error {
	if _, err := db.ExecContext(ctx,
		"DELETE FROM pending_revocations WHERE dns_name = $1 AND certificate = $2",
		strings.ToLower(dnsName), certPEM); err != nil {
		return fmt.Errorf("remove the pending revocation of %s: %w", dnsName, err)
	}
	return nil
}

// CountPendingRevocations returns the number of pending revocations of all names.
func CountPendingRevocations(ctx context.Context, db Querier) (int, error) {
	var n int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM pending_revocations").Scan(&n); err != nil {
		return 0, fmt.Errorf("count the pending revocations: %w", err)
	}
	return n, nil
}
