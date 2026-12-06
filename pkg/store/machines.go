package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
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
	ID       string // Hex SHA-256 of the public key of the machine.
	Hostname string
	State    MachineState
}

// LookupMachine returns the machine with the ID id. If there is no such machine, the error
// wraps ErrMachineNotFound.
func LookupMachine(ctx context.Context, db *sql.DB, id string) (Machine, error) {
	m := Machine{ID: id}
	err := db.QueryRowContext(ctx, "SELECT hostname, state FROM machines WHERE id = $1", id).
		Scan(&m.Hostname, &m.State)
	if errors.Is(err, sql.ErrNoRows) {
		return Machine{}, fmt.Errorf("look up machine %s: %w", id, ErrMachineNotFound)
	}
	if err != nil {
		return Machine{}, fmt.Errorf("look up machine %s: %w", id, err)
	}
	return m, nil
}

// PutMachine adds m, or replaces the hostname and the state of the machine with the same ID.
func PutMachine(ctx context.Context, db *sql.DB, m Machine) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO machines (id, hostname, state) VALUES ($1, $2, $3)
		ON CONFLICT (id) DO UPDATE SET hostname = excluded.hostname, state = excluded.state`,
		m.ID, m.Hostname, m.State)
	if err != nil {
		return fmt.Errorf("put machine %s: %w", m.ID, err)
	}
	return nil
}
