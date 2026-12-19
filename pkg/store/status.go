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

// StatusMaxAge is the age after which ListAllStatus ignores a report. A client reports at each
// reconcile, and a reconcile is at least once in 24 hours, so an older report is from a name
// that the client dropped.
const StatusMaxAge = 48 * time.Hour

// NameInUse reports whether an approved machine reported a status for dnsName in the time since.
func NameInUse(ctx context.Context, db Querier, dnsName string, since time.Time) (bool, error) {
	var used bool
	err := db.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM certificate_status s JOIN machines m ON m.id = s.machine_id
			WHERE s.dns_name = $1 AND s.reported >= $2 AND m.state = 'approved')`,
		dnsName, since).Scan(&used)
	if err != nil {
		return false, fmt.Errorf("look for machines that use %s: %w", dnsName, err)
	}
	return used, nil
}

// ListStatus returns the statuses of the machine, sorted by DNS name.
func ListStatus(ctx context.Context, db *sql.DB, machineID string) ([]CertificateStatus, error) {
	return queryStatuses(ctx, db, machineID, false)
}

// ListAllStatus returns the current statuses of all approved machines. It leaves out a report
// that is older than StatusMaxAge, and the reports of a machine that is not approved, so that a
// dropped name or a revoked machine does not stay in the counts and in the alerts.
func ListAllStatus(ctx context.Context, db *sql.DB) ([]CertificateStatus, error) {
	return queryStatuses(ctx, db, "", true)
}

// queryStatuses reads the statuses of one machine, or of all machines if machineID is empty. With
// current, it reads only the reports that ListAllStatus describes. The two reads are two
// queries, because one query with "$1 = ” OR machine_id = $1" gets a plan that cannot use the
// primary key.
func queryStatuses(ctx context.Context, db *sql.DB, machineID string, current bool) ([]CertificateStatus, error) {
	const columns = "SELECT machine_id, dns_name, delivered, check_address, served, check_error, reported FROM certificate_status"
	var rows *sql.Rows
	var err error
	switch {
	case machineID != "":
		rows, err = db.QueryContext(ctx, columns+" WHERE machine_id = $1 ORDER BY dns_name", machineID)
	case current:
		rows, err = db.QueryContext(ctx, columns+`
			WHERE reported > now() - make_interval(secs => $1)
			AND machine_id IN (SELECT id FROM machines WHERE state = 'approved')
			ORDER BY machine_id, dns_name`, StatusMaxAge.Seconds())
	default:
		rows, err = db.QueryContext(ctx, columns+" ORDER BY machine_id, dns_name")
	}
	if err != nil {
		return nil, fmt.Errorf("list the statuses: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var statuses []CertificateStatus
	for rows.Next() {
		var s CertificateStatus
		var delivered, served []byte
		if err = rows.Scan(&s.MachineID, &s.DNSName, &delivered, &s.CheckAddress, &served, &s.CheckError, &s.Reported); err != nil {
			return nil, fmt.Errorf("list the statuses: %w", err)
		}
		s.Delivered, s.Served = delivered, served
		statuses = append(statuses, s)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list the statuses: %w", err)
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
