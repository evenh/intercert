package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// MachineState is the enrollment state of a machine.
type MachineState string

// The states of a machine. Only an approved machine can use the API.
const (
	MachinePending  MachineState = "pending"
	MachineApproved MachineState = "approved"
	MachineDenied   MachineState = "denied"
	MachineRevoked  MachineState = "revoked"
)

// ErrMachineNotFound tells that the database has no machine with the ID.
var ErrMachineNotFound = errors.New("machine not found")

// Machine is a machine that has an identity.
type Machine struct {
	ID        string // Hex SHA-256 of the public key of the machine.
	Hostname  string // The host name that the machine claimed at its last enrollment.
	State     MachineState
	PublicKey []byte    // DER SPKI.
	LastIP    string    // The source address of the last enrollment or call. Empty if not known.
	LastSeen  time.Time // The time of the last enrollment or call. Zero if not known.
	// EnrollmentKey is the name of the enrollment key of the last enrollment that had a key.
	// Empty if the machine never enrolled with a key.
	EnrollmentKey string
	Created       time.Time // The time of the first enrollment.
}

// machineColumns are the columns that scanMachine reads, in order.
const machineColumns = "id, hostname, state, public_key, coalesce(host(last_ip), ''), last_seen, enrollment_key, created"

func scanMachine(row interface{ Scan(dest ...any) error }) (Machine, error) {
	var m Machine
	var lastSeen sql.NullTime
	if err := row.Scan(&m.ID, &m.Hostname, &m.State, &m.PublicKey, &m.LastIP, &lastSeen, &m.EnrollmentKey, &m.Created); err != nil {
		return Machine{}, err
	}
	m.LastSeen = lastSeen.Time
	return m, nil
}

// LookupMachine returns the machine with the ID id. If there is no such machine, the error
// wraps ErrMachineNotFound.
func LookupMachine(ctx context.Context, db Querier, id string) (Machine, error) {
	m, err := scanMachine(db.QueryRowContext(ctx, "SELECT "+machineColumns+" FROM machines WHERE id = $1", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, fmt.Errorf("look up machine %s: %w", id, ErrMachineNotFound)
	}
	if err != nil {
		return Machine{}, fmt.Errorf("look up machine %s: %w", id, err)
	}
	return m, nil
}

// LockMachine returns the machine with the ID id and locks its row until the end of the
// transaction. If there is no such machine, the error wraps ErrMachineNotFound.
func LockMachine(ctx context.Context, tx Querier, id string) (Machine, error) {
	m, err := scanMachine(tx.QueryRowContext(ctx, "SELECT "+machineColumns+" FROM machines WHERE id = $1 FOR UPDATE", id))
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, fmt.Errorf("lock machine %s: %w", id, ErrMachineNotFound)
	}
	if err != nil {
		return Machine{}, fmt.Errorf("lock machine %s: %w", id, err)
	}
	return m, nil
}

// CountMachines returns the number of machines in the state.
func CountMachines(ctx context.Context, db Querier, state MachineState) (int, error) {
	var n int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM machines WHERE state = $1", state).Scan(&n); err != nil {
		return 0, fmt.Errorf("count the %s machines: %w", state, err)
	}
	return n, nil
}

// seenWriteInterval is the shortest time between two writes of last_seen for one machine. The
// administrator sees a machine as online for much longer than this time (see onlineWindow).
const seenWriteInterval = 10 * time.Second

// SeenMachine records that the machine with the ID id called from ip now, and returns the
// machine. If ip is empty, the last address stays. If there is no such machine, the error wraps
// ErrMachineNotFound.
func SeenMachine(ctx context.Context, db *sql.DB, id, ip string) (Machine, error) {
	// A call writes the row only if the last write is old, or the address changed. Most calls
	// then only read. A write makes a dead row version and WAL, and a machine calls often.
	m, err := scanMachine(db.QueryRowContext(ctx, `
		WITH touched AS (
			UPDATE machines SET last_seen = now(), last_ip = coalesce(nullif($2, '')::inet, last_ip)
			WHERE id = $1 AND (last_seen IS NULL OR last_seen < now() - make_interval(secs => $3)
				OR (nullif($2, '') IS NOT NULL AND last_ip IS DISTINCT FROM $2::inet))
			RETURNING *
		)
		SELECT `+machineColumns+` FROM touched
		UNION ALL
		SELECT `+machineColumns+` FROM machines WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM touched)`,
		id, ip, seenWriteInterval.Seconds()))
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, fmt.Errorf("record machine %s: %w", id, ErrMachineNotFound)
	}
	if err != nil {
		return Machine{}, fmt.Errorf("record machine %s: %w", id, err)
	}
	return m, nil
}

// EnrollMachine adds m if no machine has its ID, and returns the stored machine. It records
// m.LastIP as the current value, and m.EnrollmentKey if it is not empty.
// If the machine exists, its hostname and its state stay the same, with one exception: a pending
// machine becomes approved if m.State is approved and m.Hostname is the stored hostname. Thus a
// second enrollment cannot change a denied or revoked machine, and a machine cannot change the
// hostname that the policy and the administrator see.
func EnrollMachine(ctx context.Context, db Querier, m Machine) (Machine, error) {
	stored, err := scanMachine(db.QueryRowContext(ctx, `
		INSERT INTO machines (id, hostname, state, public_key, last_seen, last_ip, enrollment_key)
		VALUES ($1, $2, $3, $4, now(), nullif($5, '')::inet, $6)
		ON CONFLICT (id) DO UPDATE SET
			enrollment_key = coalesce(nullif(excluded.enrollment_key, ''), machines.enrollment_key),
			last_seen = excluded.last_seen,
			last_ip = coalesce(excluded.last_ip, machines.last_ip),
			state = CASE
				WHEN machines.state = 'pending' AND excluded.state = 'approved'
					AND machines.hostname = excluded.hostname THEN 'approved'
				ELSE machines.state END
		RETURNING `+machineColumns,
		m.ID, m.Hostname, m.State, m.PublicKey, m.LastIP, m.EnrollmentKey))
	if err != nil {
		return Machine{}, fmt.Errorf("enroll machine %s: %w", m.ID, err)
	}
	return stored, nil
}

// ErrTooManyPendingMachines is the error of EnrollPendingMachine when too many machines wait for
// an administrator.
var ErrTooManyPendingMachines = errors.New("too many machines wait for an administrator")

// EnrollPendingMachine does the same as EnrollMachine for a machine that waits for an
// administrator. If the machine is new and limit machines already wait, it returns
// ErrTooManyPendingMachines. A lock makes the count and the insert one step, also for parallel
// calls and for other replicas.
func EnrollPendingMachine(ctx context.Context, db *sql.DB, m Machine, limit int) (Machine, error) {
	var stored Machine
	err := InTx(ctx, db, func(tx *sql.Tx) error {
		var one int
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM (SELECT pg_advisory_xact_lock(hashtext('intercert.pending_machines'))) AS l").Scan(&one); err != nil {
			return fmt.Errorf("lock the pending machines: %w", err)
		}
		_, err := LookupMachine(ctx, tx, m.ID)
		if errors.Is(err, ErrMachineNotFound) {
			n, countErr := CountMachines(ctx, tx, MachinePending)
			if countErr != nil {
				return countErr
			}
			if n >= limit {
				return ErrTooManyPendingMachines
			}
		} else if err != nil {
			return err
		}
		stored, err = EnrollMachine(ctx, tx, m)
		return err
	})
	return stored, err
}

// ListMachines returns all machines, the most recently seen first.
func ListMachines(ctx context.Context, db *sql.DB) ([]Machine, error) {
	rows, err := db.QueryContext(ctx, "SELECT "+machineColumns+" FROM machines ORDER BY last_seen DESC NULLS LAST, id")
	if err != nil {
		return nil, fmt.Errorf("list machines: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var machines []Machine
	for rows.Next() {
		m, scanErr := scanMachine(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("list machines: %w", scanErr)
		}
		machines = append(machines, m)
	}
	if err = rows.Err(); err != nil {
		return nil, fmt.Errorf("list machines: %w", err)
	}
	return machines, nil
}

// SetMachineState sets the state of the machine with the ID id. This is the decision of an
// administrator. If there is no such machine, the error wraps ErrMachineNotFound.
func SetMachineState(ctx context.Context, db Execer, id string, state MachineState) error {
	res, err := db.ExecContext(ctx, "UPDATE machines SET state = $2 WHERE id = $1", id, state)
	if err != nil {
		return fmt.Errorf("set the state of machine %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("set the state of machine %s: %w", id, ErrMachineNotFound)
	}
	return nil
}

// DeleteMachine removes the machine with the ID id. The database removes its names and the
// status of its certificates with it. If there is no such machine, the error wraps
// ErrMachineNotFound.
func DeleteMachine(ctx context.Context, db Execer, id string) error {
	res, err := db.ExecContext(ctx, "DELETE FROM machines WHERE id = $1", id)
	if err != nil {
		return fmt.Errorf("delete machine %s: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("delete machine %s: %w", id, ErrMachineNotFound)
	}
	return nil
}
