package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrTooManyPending is the error of RequestName when the machine has the largest number of
// pending names.
var ErrTooManyPending = errors.New("the machine has too many names that wait for an administrator")

// NameState is the state of a DNS name for which the policy gives "manual".
type NameState string

// The states of a DNS name. A pending name waits for an administrator.
const (
	NamePending NameState = "pending"
	NameAllowed NameState = "allowed"
	NameDenied  NameState = "denied"
)

// MachineName is a DNS name of a machine and its state.
type MachineName struct {
	MachineID string
	DNSName   string
	State     NameState
}

// RequestName returns the state of dnsName for the machine with the ID machineID. If the
// database has no state for the name, RequestName records it as pending. If the machine has
// maxPending pending names, RequestName returns ErrTooManyPending. A lock for each machine makes
// concurrent calls on all replicas count one after the other, so the limit is exact.
func RequestName(ctx context.Context, db *sql.DB, machineID, dnsName string, maxPending int) (NameState, error) {
	var state NameState
	err := InTx(ctx, db, func(tx *sql.Tx) error {
		var one int
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext($1))) AS l", "intercert.names."+machineID).Scan(&one); err != nil {
			return fmt.Errorf("lock the names of machine %s: %w", machineID, err)
		}
		// The SELECT does not see the row of the INSERT, so not more than one part gives a row.
		return tx.QueryRowContext(ctx, `
			WITH added AS (
				INSERT INTO machine_names (machine_id, dns_name, state)
				SELECT $1, $2, 'pending'
				WHERE (SELECT count(*) FROM machine_names WHERE machine_id = $1 AND state = 'pending') < $3
				ON CONFLICT DO NOTHING RETURNING state
			)
			SELECT state FROM added
			UNION ALL
			SELECT state FROM machine_names WHERE machine_id = $1 AND dns_name = $2`,
			machineID, dnsName, maxPending).Scan(&state)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrTooManyPending
	}
	if err != nil {
		return "", fmt.Errorf("request %s for machine %s: %w", dnsName, machineID, err)
	}
	return state, nil
}

// NameStateOf returns the state of dnsName for the machine with the ID machineID, or an empty
// state if the database has none. It records nothing.
func NameStateOf(ctx context.Context, db *sql.DB, machineID, dnsName string) (NameState, error) {
	var state NameState
	err := db.QueryRowContext(ctx, "SELECT state FROM machine_names WHERE machine_id = $1 AND dns_name = $2", machineID, dnsName).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the state of %s for machine %s: %w", dnsName, machineID, err)
	}
	return state, nil
}

// DecideNames records the decision of an administrator for dnsNames of the machine. If
// dnsNames is empty, the decision applies to all pending names of the machine.
func DecideNames(ctx context.Context, db Execer, machineID string, state NameState, dnsNames []string) error {
	var err error
	if len(dnsNames) == 0 {
		_, err = db.ExecContext(ctx, `
			UPDATE machine_names SET state = $2, decided = now()
			WHERE machine_id = $1 AND state = 'pending'`, machineID, state)
	} else {
		_, err = db.ExecContext(ctx, `
			INSERT INTO machine_names (machine_id, dns_name, state, decided)
			SELECT $1, unnest($3::text[]), $2, now()
			ON CONFLICT (machine_id, dns_name) DO UPDATE SET state = excluded.state, decided = now()`,
			machineID, state, dnsNames)
	}
	if err != nil {
		return fmt.Errorf("decide the names of machine %s: %w", machineID, err)
	}
	return nil
}

// ListNames returns the DNS names of all machines that have a state.
func ListNames(ctx context.Context, db *sql.DB) ([]MachineName, error) {
	rows, err := db.QueryContext(ctx, "SELECT machine_id, dns_name, state FROM machine_names ORDER BY machine_id, dns_name")
	if err != nil {
		return nil, fmt.Errorf("list names: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var names []MachineName
	for rows.Next() {
		var n MachineName
		if err = rows.Scan(&n.MachineID, &n.DNSName, &n.State); err != nil {
			return nil, fmt.Errorf("list names: %w", err)
		}
		names = append(names, n)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list names: %w", err)
	}
	return names, nil
}
