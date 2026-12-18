package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

// CertificateStatus is the state of a certificate on a machine, as the machine reports it.
type CertificateStatus struct {
	MachineID string
	DNSName   string
	// Delivered and Served are protojson of the CertificateInfo of the API. Nil if not known.
	Delivered    json.RawMessage
	CheckAddress string
	Served       json.RawMessage
	CheckError   string
	Reported     time.Time
}

// ReportStatus records the statuses. Each status replaces the status of its machine and name.
func ReportStatus(ctx context.Context, db *sql.DB, statuses []CertificateStatus) error {
	return InTx(ctx, db, func(tx *sql.Tx) error {
		for _, s := range statuses {
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO certificate_status (machine_id, dns_name, delivered, check_address, served, check_error)
				VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (machine_id, dns_name) DO UPDATE SET delivered = excluded.delivered,
					check_address = excluded.check_address, served = excluded.served,
					check_error = excluded.check_error, reported = now()`,
				s.MachineID, s.DNSName, nullJSON(s.Delivered), s.CheckAddress, nullJSON(s.Served), s.CheckError,
			); err != nil {
				return fmt.Errorf("record the status of %s on machine %s: %w", s.DNSName, s.MachineID, err)
			}
		}
		return nil
	})
}

// ListStatus returns the statuses of the machine, sorted by DNS name.
func ListStatus(ctx context.Context, db *sql.DB, machineID string) ([]CertificateStatus, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT machine_id, dns_name, delivered, check_address, served, check_error, reported
		FROM certificate_status WHERE machine_id = $1 ORDER BY dns_name`, machineID)
	if err != nil {
		return nil, fmt.Errorf("list the statuses of machine %s: %w", machineID, err)
	}
	defer func() { _ = rows.Close() }()
	var statuses []CertificateStatus
	for rows.Next() {
		var s CertificateStatus
		var delivered, served []byte
		if err = rows.Scan(&s.MachineID, &s.DNSName, &delivered, &s.CheckAddress, &served, &s.CheckError, &s.Reported); err != nil {
			return nil, fmt.Errorf("list the statuses of machine %s: %w", machineID, err)
		}
		s.Delivered, s.Served = delivered, served
		statuses = append(statuses, s)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list the statuses of machine %s: %w", machineID, err)
	}
	return statuses, nil
}

// ListAllStatus returns the statuses of all machines.
func ListAllStatus(ctx context.Context, db *sql.DB) ([]CertificateStatus, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT machine_id, dns_name, delivered, check_address, served, check_error, reported
		FROM certificate_status ORDER BY machine_id, dns_name`)
	if err != nil {
		return nil, fmt.Errorf("list all statuses: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var statuses []CertificateStatus
	for rows.Next() {
		var s CertificateStatus
		var delivered, served []byte
		if err = rows.Scan(&s.MachineID, &s.DNSName, &delivered, &s.CheckAddress, &served, &s.CheckError, &s.Reported); err != nil {
			return nil, fmt.Errorf("list all statuses: %w", err)
		}
		s.Delivered, s.Served = delivered, served
		statuses = append(statuses, s)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list all statuses: %w", err)
	}
	return statuses, nil
}

// nullJSON returns nil for an empty value, so the column is NULL.
func nullJSON(v json.RawMessage) any {
	if len(v) == 0 {
		return nil
	}
	return []byte(v)
}
