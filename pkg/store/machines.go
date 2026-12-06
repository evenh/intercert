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
}

// machineColumns are the columns that scanMachine reads, in order.
const machineColumns = "hostname, state, public_key, coalesce(host(last_ip), ''), last_seen"

func scanMachine(row *sql.Row, id string) (Machine, error) {
	m := Machine{ID: id}
	var lastSeen sql.NullTime
	if err := row.Scan(&m.Hostname, &m.State, &m.PublicKey, &m.LastIP, &lastSeen); err != nil {
		return Machine{}, err
	}
	m.LastSeen = lastSeen.Time
	return m, nil
}

// LookupMachine returns the machine with the ID id. If there is no such machine, the error
// wraps ErrMachineNotFound.
func LookupMachine(ctx context.Context, db *sql.DB, id string) (Machine, error) {
	m, err := scanMachine(db.QueryRowContext(ctx, "SELECT "+machineColumns+" FROM machines WHERE id = $1", id), id)
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, fmt.Errorf("look up machine %s: %w", id, ErrMachineNotFound)
	}
	if err != nil {
		return Machine{}, fmt.Errorf("look up machine %s: %w", id, err)
	}
	return m, nil
}

// SeenMachine records that the machine with the ID id called from ip now, and returns the
// machine. If ip is empty, the last address stays. If there is no such machine, the error wraps
// ErrMachineNotFound.
func SeenMachine(ctx context.Context, db *sql.DB, id, ip string) (Machine, error) {
	m, err := scanMachine(db.QueryRowContext(ctx, `
		UPDATE machines SET last_seen = now(), last_ip = coalesce(nullif($2, '')::inet, last_ip)
		WHERE id = $1 RETURNING `+machineColumns, id, ip), id)
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, fmt.Errorf("record machine %s: %w", id, ErrMachineNotFound)
	}
	if err != nil {
		return Machine{}, fmt.Errorf("record machine %s: %w", id, err)
	}
	return m, nil
}

// EnrollMachine adds m if no machine has its ID, and returns the stored machine. It records
// m.Hostname and m.LastIP as the current values.
// If the machine exists, its state stays the same, with one exception: a pending machine becomes
// approved if m.State is approved. Thus a second enrollment cannot change a denied or revoked
// machine.
func EnrollMachine(ctx context.Context, db *sql.DB, m Machine) (Machine, error) {
	stored, err := scanMachine(db.QueryRowContext(ctx, `
		INSERT INTO machines (id, hostname, state, public_key, last_seen, last_ip)
		VALUES ($1, $2, $3, $4, now(), nullif($5, '')::inet)
		ON CONFLICT (id) DO UPDATE SET
			hostname = excluded.hostname,
			last_seen = excluded.last_seen,
			last_ip = coalesce(excluded.last_ip, machines.last_ip),
			state = CASE
				WHEN machines.state = 'pending' AND excluded.state = 'approved' THEN 'approved'
				ELSE machines.state END
		RETURNING `+machineColumns,
		m.ID, m.Hostname, m.State, m.PublicKey, m.LastIP), m.ID)
	if err != nil {
		return Machine{}, fmt.Errorf("enroll machine %s: %w", m.ID, err)
	}
	return stored, nil
}
