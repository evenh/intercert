package store

import (
	"errors"
	"testing"
)

func TestMachines(t *testing.T) {
	t.Parallel()
	db := testDB(t)
	ctx := t.Context()

	if _, err := LookupMachine(ctx, db, "missing"); !errors.Is(err, ErrMachineNotFound) {
		t.Fatalf("LookupMachine(missing) error = %v, want ErrMachineNotFound", err)
	}
	m := Machine{ID: "abc", Hostname: "web1", State: MachinePending}
	if err := PutMachine(ctx, db, m); err != nil {
		t.Fatal(err)
	}
	m.State = MachineApproved
	if err := PutMachine(ctx, db, m); err != nil {
		t.Fatal(err)
	}
	if got, err := LookupMachine(ctx, db, "abc"); err != nil || got != m {
		t.Fatalf("LookupMachine = %+v, %v, want %+v", got, err, m)
	}
	if err := PutMachine(ctx, db, Machine{ID: "x", Hostname: "y", State: "unknown"}); err == nil {
		t.Fatal("PutMachine accepted an unknown state")
	}
}
